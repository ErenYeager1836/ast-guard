# ast-guard

[![CI](https://github.com/ErenYeager1836/ast-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/ErenYeager1836/ast-guard/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/ast-guard)](https://pypi.org/project/ast-guard/)
[![Downloads](https://img.shields.io/pypi/dm/ast-guard)](https://pypistats.org/packages/ast-guard)
[![Dependent repos](https://img.shields.io/librariesio/dependent-repos/pypi/ast-guard)](https://libraries.io/pypi/ast-guard/usage)
[![Dependent packages](https://img.shields.io/librariesio/dependents/pypi/ast-guard)](https://libraries.io/pypi/ast-guard/dependents)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python: 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0%20runtime-brightgreen.svg)](pyproject.toml)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0%20Compliant-orange.svg)](https://sarifweb.azurewebsites.net/)

> **A Lightweight, AST-Based Static Application Security Testing (SAST) Scanner for Python with SARIF 2.1.0 & GitHub Code Scanning Integration.**

---

## Security & Authorization Notice

> [!IMPORTANT]
> **Authorized Testing Notice**: `ast-guard` is strictly designed for analyzing source code repositories and local codebases that you own or have explicit authorization to test. It does not perform network exploitation or target external systems without authorization. No live credentials or production secrets are embedded in this repository.

---

## Overview

Most beginner security linters rely on regular expressions (`regex`), which suffer from catastrophic false-positive rates (matching harmless comments or docstrings) and miss real vulnerabilities split across statements.

`ast-guard` parses Python source code into Python's native **Abstract Syntax Tree (`ast`)**, performing structural syntactic analysis and intra-procedural assignment inspection to detect security vulnerabilities before code ever reaches production.

### Key Capabilities
- **Zero Runtime Dependencies**: Built entirely with Python's standard library (`ast`, `tokenize`, `argparse`, `dataclasses`, `pathlib`).
- **Single-Pass Node Dispatch**: Dispatches AST nodes directly to registered rules based on Python node types (`ast.Call`, `ast.Assign`), traversing the syntax tree in a single pass.
- **Architecture Decision Record**: [ADR 0001: AST Visitor vs. Regex Pattern Matching](docs/adr/0001-ast-visitor-vs-regex-sast.md).
- **OWASP Top 10 & CWE Mapping**: Detects SQL injection, command injection, insecure deserialization, broken crypto, dynamic code execution, TOCTOU race conditions, debug misconfigurations, and hardcoded credentials.
- **Import-Aware Call Resolution**: `import subprocess as sp`, `from os import system`, `from pickle import loads as l` and friends are resolved to the real API before rules match, so aliased calls are caught and look-alikes (`from re import compile`, `from json import loads`) are not.
- **Baselines for Gradual Adoption**: `--baseline report.sarif` hides findings that already existed and fails CI only on new ones. Fingerprints ignore line numbers, so moving code does not resurface old findings.
- **Intra-Procedural Variable Inspection**: Traces local variable assignments (e.g. `query = f"SELECT..."; cursor.execute(query)`) rather than naive direct call checks.
- **OASIS SARIF 2.1.0 Output**: Exports directly into the standard Static Analysis Results Interchange Format for native GitHub Security tab / Code Scanning alerts, with `security-severity` scores (so GitHub labels alerts critical/high/medium/low) and stable `partialFingerprints` (so GitHub and [sarif-triage](https://github.com/ErenYeager1836/sarif-triage) track an alert across commits).
- **Developer-Friendly Suppressions**: Supports `# nosec` and `# ast-guard: ignore[RULE_ID]` inline comments via lexical tokenization.
- **CI/CD Quality Gates**: Configurable failure thresholds (`--fail-on HIGH`, `--fail-on MEDIUM`, or `--fail-on NEVER`).

---

## Architecture

```
                          Python Source Files (.py)
                                     |
                                     v
                       +---------------------------+
                       | Tokenizer & AST Parser    |
                       | - Extracts # nosec lines  |
                       | - ast.parse() into AST    |
                       +-------------+-------------+
                                     |
                                     v
                       +---------------------------+
                       | Single-Pass AST Dispatch  |
                       | - ast.Call   -> AG-101..7 |
                       | - ast.Assign -> AG-108    |
                       +-------------+-------------+
                                     |
                                     v
                       +---------------------------+
                       | Inline Suppression Filter |
                       | - Filters # nosec / tags  |
                       | - Applies severity floor  |
                       +-------------+-------------+
                                     |
                   +-----------------+-----------------+
                   |                                   |
                   v                                   v
       +-----------------------+           +-----------------------+
       |   Console Formatter   |           |    SARIF 2.1.0 & JSON |
       | - Color badges        |           | - GitHub Code Scanning|
       | - Code snippets (>)   |           | - CI/CD pipeline gate |
       | - Remediation steps   |           +-----------------------+
       +-----------------------+
```

---

## Detection Rules Reference

| Rule ID | Severity | CWE | OWASP Category | Vulnerability Detected | Remediation |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **AG-101** | `HIGH` | CWE-89 | A03:2021-Injection | SQL Injection (f-strings, `.format()`, `%`, concatenation in queries) | Use parameterized queries (e.g., `cursor.execute("SELECT ... WHERE id = %s", (uid,))`) |
| **AG-102** | `HIGH` | CWE-78 | A03:2021-Injection | Command Injection (`os.system`, `os.popen`, `subprocess` with `shell=True`) | Pass arguments as a list with `shell=False` (`subprocess.run(["cmd", arg])`) |
| **AG-103** | `CRITICAL` | CWE-502 | A08:2021-Data Integrity | Insecure Deserialization (`pickle.loads`, `yaml.load` without `SafeLoader`) | Use `json.loads` or `yaml.safe_load()` |
| **AG-104** | `MEDIUM` | CWE-327 | A02:2021-Crypto Failures | Broken Cryptography / Hashes (MD5, SHA-1 in security context) | Upgrade to SHA-256; declare `usedforsecurity=False` for checksums |
| **AG-105** | `HIGH` | CWE-95 | A03:2021-Injection | Dangerous Dynamic Code Execution (`eval()`, `exec()`, `compile()`) | Use `ast.literal_eval()` or structured JSON parsing |
| **AG-106** | `MEDIUM` | CWE-377 | A01:2021-Broken Access | Insecure Temporary Files (`tempfile.mktemp()` TOCTOU race conditions) | Use `tempfile.NamedTemporaryFile()` or `tempfile.mkstemp()` |
| **AG-107** | `HIGH` | CWE-489 | A05:2021-Misconfiguration | Insecure Debug Mode / All-Interface Binding (`app.run(debug=True, host="0.0.0.0")`) | Bind strictly to `127.0.0.1` and disable `debug=True` in production |
| **AG-108** | `HIGH` | CWE-798 | A07:2021-Auth Failures | Hardcoded Secrets / High-Entropy API Keys assigned to sensitive identifiers | Read secrets via `os.environ` or a secrets manager |

---

## Why AST Over Regular Expressions?

In technical AppSec interviews, a common question is: *"Why can't you just scan for vulnerabilities with grep or regular expressions?"*

| Dimension | Regex Scanners (e.g. naive grep) | AST Scanners (`ast-guard`) |
| :--- | :--- | :--- |
| **Comment Immunity** | Regex flags vulnerable terms inside comments or documentation strings. | AST parser ignores comments entirely when traversing code statements. |
| **Context Awareness** | Regex cannot tell if `md5` is a function call, a variable name, or an imported module. | AST differentiates `ast.Call`, `ast.Name`, and `ast.Attribute`. |
| **Intra-Procedural Taint** | Cannot track if `query = f"..."` on line 10 is passed into `execute(query)` on line 12. | Inspects assignment nodes (`ast.Assign`) within the same AST scope. |
| **Keyword Arguments** | Regex struggles with arbitrary argument positions (e.g. `hashlib.md5(data, usedforsecurity=False)`). | AST cleanly inspects `ast.keyword(arg='usedforsecurity', value=ast.Constant(value=False))`. |

---

## Installation

### From PyPI

```bash
pip install ast-guard
```

Or run it without installing it into your environment:

```bash
pipx run ast-guard --help
```

### Docker

```bash
docker run --rm -u "$(id -u):$(id -g)" -v "$PWD:/src" ghcr.io/erenyeager1836/ast-guard . --sarif results.sarif
```

The image runs as an unprivileged user (`-u` above lets it write the SARIF file into your directory) and is published for `linux/amd64` and `linux/arm64`.

### From Source
Clone the repository and install locally:

```bash
git clone https://github.com/ErenYeager1836/ast-guard.git
cd ast-guard

# Run directly via Python without installing
python -m ast_guard --help

# Or install in editable mode
pip install -e .

# Or install directly from GitHub
pip install git+https://github.com/ErenYeager1836/ast-guard.git
```

---

## Usage

### 1. Basic Scan
Scan a directory or single Python file:

```bash
# Scan a directory
python -m ast_guard src/

# Scan a single file
python -m ast_guard examples/vulnerable_app.py
```

### 2. Export SARIF for GitHub Code Scanning
```bash
python -m ast_guard src/ --sarif results.sarif
```

### 3. Machine-Readable JSON Export
```bash
python -m ast_guard src/ --format json --output results.json
```

### 4. CI Quality Gates & Severity Thresholds
```bash
# Fail build (exit code 1) only if CRITICAL or HIGH vulnerabilities are found
python -m ast_guard src/ --fail-on HIGH

# Report only MEDIUM and above, ignoring LOW/INFO
python -m ast_guard src/ --severity MEDIUM

# Never fail build (exit code 0 always, useful for dry runs)
python -m ast_guard src/ --fail-on NEVER
```

### 5. Adopt on an Existing Codebase with a Baseline
```bash
# Once: record today's findings and commit the file
python -m ast_guard src/ --sarif .ast-guard-baseline.sarif --fail-on NEVER

# In CI: only findings that are not in the baseline are reported and can fail the build
python -m ast_guard src/ --baseline .ast-guard-baseline.sarif --fail-on HIGH
```
A baseline can be any earlier SARIF or JSON report from ast-guard. Findings match by fingerprint: rule, file path, the flagged line's text (whitespace-normalised) and an occurrence counter, but not the line number.

### 6. Disable Specific Rules or Ignore Directories
```bash
# Disable MD5/SHA1 rule (AG-104) and ignore legacy migrations directory
python -m ast_guard src/ --disable-rule AG-104 --ignore-dir migrations
```

### 7. View All Rules
```bash
python -m ast_guard --list-rules
```

---

## Demo Output

Running `python -m ast_guard examples/vulnerable_app.py`:

```
=== ast-guard Security Scan Report ===
Target: examples/vulnerable_app.py

1. [HIGH] SQL Injection in Query Execution (AG-101 | CWE-89 | A03:2021-Injection)
   Location: examples/vulnerable_app.py:22:4
   Issue:    Possible SQL injection detected: variable 'query' passed to 'cursor.execute()' was dynamically formatted on line 21.
   Snippet:
          21 |     query = f"SELECT * FROM users WHERE id = {user_id}"
      >   22 |     cursor.execute(query)
          23 | 
   Remediation: Use parameterized queries provided by your database driver (e.g., cursor.execute('SELECT * FROM users WHERE id = %s', (user_id,)) or an ORM like SQLAlchemy) to safely bind parameters and prevent SQL injection.

2. [HIGH] Command Injection / Insecure Shell Execution (AG-102 | CWE-78 | A03:2021-Injection)
   Location: examples/vulnerable_app.py:27:4
   Issue:    Direct shell invocation via 'os.system' detected. Vulnerable to command injection.
   Snippet:
          26 |     # AG-102: Command Injection via os.system and shell=True
      >   27 |     os.system("ping -c 1 " + target_host)
          28 |     subprocess.run(f"traceroute {target_host}", shell=True, check=True)
   Remediation: Pass arguments as a sequence (list of strings) and set shell=False (e.g., subprocess.run(['command', arg1, arg2], check=True, shell=False)). Avoid os.system.

3. [CRITICAL] Insecure Deserialization (AG-103 | CWE-502 | A08:2021-Software and Data Integrity Failures)
   Location: examples/vulnerable_app.py:33:10
   Issue:    Insecure deserialization via 'pickle.loads'. Pickle byte streams can execute arbitrary code during unpickling.
   Snippet:
          32 |     # AG-103: Insecure Deserialization via pickle and unsafe yaml
      >   33 |     obj = pickle.loads(payload)
          34 |     cfg = yaml.load("user: admin\nrole: root")
   Remediation: Avoid using pickle for untrusted data; use secure data interchange formats such as JSON or Protocol Buffers. For YAML, always use yaml.safe_load() or specify Loader=yaml.SafeLoader.

------------------------------------------------------------
Files Scanned: 1  |  Lines: 68  |  Duration: 0.00s
Findings: 11 (Critical: 2, High: 6, Medium: 3, Low: 0)  |  Suppressed: 0
------------------------------------------------------------
```

---

## Inline False-Positive Suppressions

Developers can suppress intentional or verified safe patterns using inline comments:

```python
# Suppress all rules on this line:
os.system("clear")  # nosec

# Suppress only a specific rule (e.g. AG-102 command injection):
os.system("clear")  # nosec: AG-102
# or using explicit syntax:
os.system("clear")  # ast-guard: ignore[AG-102]
```

---

## GitHub Actions CI Integration

### Option 1: Using the Composite Action (Recommended)
Integrate `ast-guard` directly into any GitHub workflow in 3 lines:

```yaml
name: Security Scan

on:
  push:
    branches: [ main ]
  pull_request:

jobs:
  sast:
    name: Run ast-guard SAST
    runs-on: ubuntu-latest
    permissions:
      security-events: write
      contents: read
    steps:
      - uses: actions/checkout@v4

      - name: Scan with ast-guard
        uses: ErenYeager1836/ast-guard@main # no tagged release yet; pin to a commit SHA or release tag once one exists
        with:
          target: '.'
          format: 'sarif'
          output: 'ast-guard.sarif'
          severity: 'LOW'
          fail-on: 'HIGH'

      - name: Upload to GitHub Code Scanning
        uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: 'ast-guard.sarif'
```

### Option 2: Direct Command Line Integration
```yaml
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.11"
      - name: Scan Codebase & Export SARIF
        run: |
          pip install ast-guard
          ast-guard . --sarif results.sarif --fail-on HIGH
      - name: Upload to GitHub Code Scanning
        uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: results.sarif
```

---

## Pre-commit Integration

Add `ast-guard` to your project's `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/ErenYeager1836/ast-guard
    rev: main  # no tagged release yet; pin to a commit SHA or release tag once one exists
    hooks:
      - id: ast-guard
        args: ["--fail-on", "HIGH"]
```

---

## Testing

Run the full automated test suite (65 unit and integration tests):

```bash
python -m unittest discover -s tests -v
```

All tests run in under a second without network access.

`tests/corpus/` is a labelled corpus: each line that must be reported carries an `# expect: AG-xxx` marker, and `tests/test_corpus.py` fails on any missed line (false negative) or any extra finding (false positive). It covers direct calls, aliased imports and look-alike APIs. On this corpus 0.1.0 caught 9 of 18 marked lines and raised 1 false positive (`from re import compile` reported as `eval`-style code execution); 0.2.0 catches 18 of 18 with none. On scrapy (see below) both versions report the same 13 production findings.

---

## Limitations

- **Intra-Procedural Scope**: Tracks variable assignments within the same source file. Cross-file data flow and inter-procedural taint analysis across module imports are not yet modeled.
- **Python Only**: Analyzes Python AST (`.py` files). Does not scan JavaScript, Go, or configuration files.
- **Test Directory Exclusions**: By default, recursive directory scans ignore standard test suites (`tests/`, `test/`, `testing/`) to minimize false positives from test fixtures and mocks. Pass `--include-tests` to scan test suites.
- **Heuristic Entropy & Formatting**: High-entropy strings are strong indicators of secrets, but base64-encoded static binary blobs or non-sensitive hashes can trigger false positives without allowlist filtering.
- **Evaluation on Real-World Code (`scrapy`)**:
  When evaluated against [`scrapy`](https://github.com/scrapy/scrapy) (commit `1bc0473909e4e5a3d0b62710715b6383c5641765`):
  - **With Test Directories Included (`--include-tests`)**: 543 files scanned, 0 files skipped, 111,533 lines of code, and 30 findings total (17 located in `tests/`, 13 in production code).
  - **With Default Test Exclusion**: 210 files scanned, 333 files skipped, 39,685 lines of code, yielding 13 findings in ~1.2s.
  - **Production Findings Review**: 13 of 13 production findings reviewed:
    - 4 Insecure Deserialization (`pickle.load` / `pickle.loads` in `spiderstate.py` and `httpcache.py`; valid pattern matches, risk depends on file trust).
    - 4 Dynamic Code Execution (`eval` / `compile` in `shell.py`, `utils/engine.py`, and `remote_control.py`).
    - 5 Weak Cryptography (`hashlib.md5` / `hashlib.sha1` in `pqueues.py`, `utils/request.py`, `pipelines/images.py`, and `pipelines/files.py`).
- **Noqa Comment Suppression Limitation**: Scrapy marks its dynamic execution, pickle caches, and non-cryptographic hashes with flake8/bandit `# noqa: S...` comments (e.g., `# noqa: S307`, `# noqa: S324`, `# noqa: S301`). `ast-guard` honors `# nosec` and `# ast-guard: ignore[...]`, but does not honor `# noqa: S...` directives.

---

## Roadmap

- [ ] **Cross-file Taint Tracking**: Build symbol table resolving function imports across packages to track data flow from API route handlers to DB sinks.
- [ ] **Custom YAML Rule Definitions**: Allow security engineers to define new AST rules in declarative YAML.
- [x] **Pre-commit Hook Plugin**: Packaged as an official pre-commit hook in `.pre-commit-hooks.yaml`.
- [ ] **Multi-language AST Support**: Evaluate `tree-sitter` bindings for C/C++ and Go security scanning.

---

## License

This project is licensed under the [MIT License](LICENSE) &copy; 2026 Nithishvelan M (ErenYeager1836).
