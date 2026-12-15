"""
RuleContext manages file-level context during AST traversal.

Stores the source lines, file metadata, and extracted inline suppression comments
(e.g., `# nosec` or `# ast-guard: ignore[RULE_ID]`).
"""

from __future__ import annotations

import ast
import io
import tokenize
from pathlib import Path
from typing import Any, Dict, Optional, Set


def collect_imports(tree: Optional[ast.AST]) -> Dict[str, str]:
    """
    Map every name an import statement binds in the file to the fully
    qualified name it refers to:

        import subprocess as sp        ->  {"sp": "subprocess"}
        import os.path                 ->  {"os": "os"}
        from os import system as run   ->  {"run": "os.system"}
        from builtins import eval      ->  {"eval": "eval"}

    Imports anywhere in the file count (module level, inside functions, in
    try/except fallbacks). That is a deliberate over-approximation: a name
    bound by an import in one function and by something else in another is
    resolved as the import everywhere. Relative imports refer to the
    project's own modules and are left unresolved.
    """
    names: Dict[str, str] = {}
    if tree is None:
        return names
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.asname:
                    names[alias.asname] = alias.name
                else:
                    top = alias.name.split(".", 1)[0]
                    names[top] = top
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            for alias in node.names:
                if alias.name == "*":
                    continue
                qualified = f"{node.module}.{alias.name}"
                if node.module == "builtins":
                    qualified = alias.name
                names[alias.asname or alias.name] = qualified
    return names


class RuleContext:
    """
    Context passed to rules during AST node inspection.
    """

    def __init__(self, file_path: Path, source_code: str, tree: Optional[Any] = None):
        self.file_path = file_path
        self.source_code = source_code
        self.source_lines = source_code.splitlines()
        self.tree = tree
        self.imports: Dict[str, str] = collect_imports(tree)
        self.suppressions: Dict[int, Set[str]] = self._parse_suppressions(source_code)

    def _parse_suppressions(self, source: str) -> Dict[int, Set[str]]:
        """
        Tokenizes source code to find developer comments containing suppressions:
        - `# nosec`: suppress all rules on this line
        - `# nosec: AG-101, AG-102`: suppress specific rules on this line
        - `# ast-guard: ignore[AG-101]`: suppress specific rule
        - `# ast-guard: ignore-all`: suppress all rules on this line
        """
        suppressions: Dict[int, Set[str]] = {}
        try:
            tokens = tokenize.tokenize(io.BytesIO(source.encode("utf-8")).readline)
            for tok in tokens:
                if tok.type == tokenize.COMMENT:
                    text = tok.string.strip()
                    line = tok.start[0]

                    # Pattern 1: # nosec / # nosec: RULE1, RULE2
                    if "# nosec" in text:
                        if line not in suppressions:
                            suppressions[line] = set()
                        after_nosec = text.split("# nosec", 1)[1].strip()
                        if after_nosec.startswith(":"):
                            rule_ids = [r.strip() for r in after_nosec[1:].split(",") if r.strip()]
                            suppressions[line].update(rule_ids)
                        else:
                            # Wildcard suppression on this line
                            suppressions[line].add("*")

                    # Pattern 2: # ast-guard: ignore[AG-101] or # ast-guard: ignore-all
                    elif "# ast-guard:" in text:
                        if line not in suppressions:
                            suppressions[line] = set()
                        cmd = text.split("# ast-guard:", 1)[1].strip()
                        if "ignore-all" in cmd:
                            suppressions[line].add("*")
                        elif "ignore[" in cmd and "]" in cmd:
                            rules_part = cmd.split("ignore[", 1)[1].split("]", 1)[0]
                            rule_ids = [r.strip() for r in rules_part.split(",") if r.strip()]
                            suppressions[line].update(rule_ids)
        except Exception:
            # Fallback if tokenization fails: scanner proceeds without suppressions
            pass

        return suppressions

    def resolve_name(self, dotted: Optional[str]) -> Optional[str]:
        """
        Rewrite a dotted name so its first component is the module it was
        imported from: with `import subprocess as sp`, `sp.run` becomes
        `subprocess.run`; with `from os import system`, `system` becomes
        `os.system`. Names that no import binds are returned unchanged.
        """
        if not dotted:
            return dotted
        head, sep, rest = dotted.partition(".")
        target = self.imports.get(head)
        if target is None:
            return dotted
        return f"{target}{sep}{rest}"

    def is_suppressed(self, line: int, rule_id: str) -> bool:
        """
        Checks whether a finding at the specified line is suppressed by a developer comment.
        """
        if line in self.suppressions:
            rules = self.suppressions[line]
            if "*" in rules or rule_id in rules:
                return True
        return False

    def get_snippet(self, line: int, context_lines: int = 1) -> str:
        """
        Extracts code snippet surrounding line number for human-readable output.
        """
        if not self.source_lines or line < 1 or line > len(self.source_lines):
            return ""

        start = max(1, line - context_lines)
        end = min(len(self.source_lines), line + context_lines)

        snippet_parts = []
        for lineno in range(start, end + 1):
            prefix = " > " if lineno == line else "   "
            line_str = self.source_lines[lineno - 1]
            snippet_parts.append(f"{prefix}{lineno:4d} | {line_str}")

        return "\n".join(snippet_parts)
