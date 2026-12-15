"""
Core AST analysis and file traversal engine for ast-guard.

Coordinates file discovery, AST parsing, node-type dispatch optimization,
inline suppression evaluation, and result aggregation.
"""

from __future__ import annotations

import ast
import hashlib
import os
import time
from collections import defaultdict
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple, Type

from ast_guard.context import RuleContext
from ast_guard.models import Finding, ScanError, ScanResult, Severity
from ast_guard.rules import RuleRegistry, get_default_registry
from ast_guard.rules.base import BaseRule


class ASTScannerVisitor(ast.NodeVisitor):
    """
    Single-pass AST Visitor that dispatches nodes to registered rules based on
    node type, eliminating redundant traversals and maximizing scanning speed.
    """

    def __init__(self, rules_by_type: Dict[Type[ast.AST], List[BaseRule]], context: RuleContext):
        self.rules_by_type = rules_by_type
        self.context = context
        self.raw_findings: List[Finding] = []

    def generic_visit(self, node: ast.AST) -> None:
        # Check if any rules subscribe to this exact node type or supertypes
        node_cls = type(node)
        applicable_rules = self.rules_by_type.get(node_cls, [])

        for rule in applicable_rules:
            findings = rule.check_node(node, self.context)
            if findings:
                self.raw_findings.extend(findings)

        super().generic_visit(node)


class ScannerEngine:
    """
    Main orchestration engine for ast-guard.
    """

    DEFAULT_IGNORED_DIRS: Set[str] = {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "env",
        "__pycache__",
        "build",
        "dist",
        "*.egg-info",
        ".eggs",
        ".pytest_cache",
        ".tox",
        "node_modules",
    }

    DEFAULT_TEST_DIRS: Set[str] = {
        "tests",
        "test",
        "testing",
    }

    def __init__(
        self,
        registry: Optional[RuleRegistry] = None,
        disabled_rules: Optional[List[str]] = None,
        min_severity: Severity = Severity.LOW,
        custom_ignored_dirs: Optional[Set[str]] = None,
        include_tests: bool = False,
        baseline: Optional[Iterable[str]] = None,
    ):
        self.registry = registry or get_default_registry()
        self.min_severity = min_severity
        self.include_tests = include_tests
        self.baseline: Set[str] = set(baseline or ())
        self.custom_ignored_dirs = set(custom_ignored_dirs) if custom_ignored_dirs else set()
        self.ignored_dirs = set(self.DEFAULT_IGNORED_DIRS)
        if custom_ignored_dirs:
            self.ignored_dirs.update(custom_ignored_dirs)

        active_rules = self.registry.get_active_rules(disabled_rules)

        # Build type dispatch table for fast visitor execution
        self.rules_by_type: Dict[Type[ast.AST], List[BaseRule]] = defaultdict(list)
        for rule in active_rules:
            for node_type in rule.target_node_types:
                self.rules_by_type[node_type].append(rule)

    def scan_path(self, target_path: str | Path) -> ScanResult:
        """
        Scans a file or directory recursively and returns aggregated results.
        """
        return self.scan_paths([target_path])

    def scan_paths(self, target_paths: Sequence[str | Path]) -> ScanResult:
        """
        Scans one or more files or directories recursively and returns aggregated results.
        """
        start_time = time.perf_counter()
        paths = [Path(p).resolve() for p in target_paths]

        target_display = str(paths[0]) if len(paths) == 1 else f"{len(paths)} targets"
        result = ScanResult(target_path=target_display)

        collected_files: List[Tuple[Path, Path]] = []
        for p in paths:
            if not p.exists():
                result.errors.append(
                    ScanError(file_path=str(p), error_message=f"Target path does not exist: {p}")
                )
                result.files_skipped += 1
                continue
            # Fingerprints use paths relative to the scanned directory (or a
            # single file's parent), the same base the SARIF output uses, so
            # they do not depend on where the repository is checked out.
            root = p if p.is_dir() else p.parent
            collected_files.extend((f, root) for f in self._collect_files(p, result))

        # Deduplicate while preserving discovery order
        seen: Set[Path] = set()
        for file_path, root in collected_files:
            if file_path not in seen:
                seen.add(file_path)
                self._scan_single_file(file_path, result, root)

        result.duration_seconds = time.perf_counter() - start_time
        return result

    def _collect_files(self, path: Path, result: ScanResult) -> List[Path]:
        """
        Finds all Python files to scan, respecting ignore lists.
        Counts skipped files (e.g. non-Python files passed directly,
        or Python source files in test/ignored directories).
        """
        if path.is_file():
            if path.suffix == ".py":
                return [path]
            result.files_skipped += 1
            return []

        collected: List[Path] = []
        for root, dirs, files in os.walk(path):
            pruned_for_skip: List[str] = []
            kept_dirs: List[str] = []
            for d in dirs:
                if not self.include_tests and d in self.DEFAULT_TEST_DIRS:
                    pruned_for_skip.append(d)
                elif d in self.custom_ignored_dirs:
                    pruned_for_skip.append(d)
                elif d in self.ignored_dirs or d.endswith(".egg-info"):
                    # Silently ignore build/vcs/venv dirs
                    pass
                else:
                    kept_dirs.append(d)
            dirs[:] = kept_dirs

            # Count Python source files in pruned test or custom-ignored directories as skipped
            for pd in pruned_for_skip:
                p_path = Path(root) / pd
                for _, p_subdirs, p_files in os.walk(p_path):
                    p_subdirs[:] = [
                        sd for sd in p_subdirs
                        if sd not in self.DEFAULT_IGNORED_DIRS and not sd.endswith(".egg-info")
                    ]
                    for pf in p_files:
                        if pf.endswith(".py"):
                            result.files_skipped += 1

            for file in files:
                if file.endswith(".py"):
                    collected.append(Path(root) / file)

        return collected

    @staticmethod
    def _assign_fingerprints(findings: List[Finding], rel_path: str, lines: List[str]) -> None:
        """
        Give each finding a fingerprint built from the file path, the rule and
        the whitespace-normalised text of the flagged line, plus an occurrence
        counter for identical lines. Line numbers are deliberately left out so
        that adding code above a finding does not make it look new.
        """
        seen: Dict[Tuple[str, str], int] = {}
        for f in findings:
            idx = f.location.line_number - 1
            text = " ".join(lines[idx].split()) if 0 <= idx < len(lines) else ""
            n = seen.get((f.rule_id, text), 0)
            seen[(f.rule_id, text)] = n + 1
            digest = hashlib.sha256(f"{rel_path}\0{f.rule_id}\0{text}\0{n}".encode("utf-8"))
            f.fingerprint = digest.hexdigest()[:16]

    def _scan_single_file(self, file_path: Path, result: ScanResult, root: Optional[Path] = None) -> None:
        """
        Reads, tokenizes, and parses an individual Python file into an AST.
        """
        try:
            source_code = file_path.read_text(encoding="utf-8", errors="replace")
        except Exception as e:
            result.errors.append(
                ScanError(file_path=str(file_path), error_message=f"Failed to read file: {e}")
            )
            result.files_skipped += 1
            return

        result.files_scanned += 1
        lines = source_code.splitlines()
        result.lines_scanned += len(lines)

        try:
            tree = ast.parse(source_code, filename=str(file_path))
        except SyntaxError as e:
            result.errors.append(
                ScanError(
                    file_path=str(file_path),
                    error_message=f"SyntaxError on line {e.lineno}: {e.msg}",
                )
            )
            return
        except Exception as e:
            result.errors.append(
                ScanError(file_path=str(file_path), error_message=f"Parse failure: {e}")
            )
            return

        context = RuleContext(file_path=file_path, source_code=source_code, tree=tree)
        visitor = ASTScannerVisitor(self.rules_by_type, context)
        visitor.visit(tree)

        try:
            rel_path = file_path.relative_to(root).as_posix() if root else file_path.name
        except ValueError:
            rel_path = file_path.as_posix()
        visitor.raw_findings.sort(key=lambda f: (f.location.line_number, f.location.col_offset, f.rule_id))
        self._assign_fingerprints(visitor.raw_findings, rel_path, lines)

        # Filter suppressed, baselined and below-threshold findings
        for finding in visitor.raw_findings:
            line_no = finding.location.line_number
            if context.is_suppressed(line_no, finding.rule_id):
                result.suppressed_count += 1
                continue

            if finding.fingerprint in self.baseline:
                result.baselined_count += 1
                continue

            if finding.severity >= self.min_severity:
                result.findings.append(finding)
