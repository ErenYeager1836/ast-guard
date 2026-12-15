# GitHub Action Integration

`ast-guard` is available as a reusable Composite GitHub Action.

## Quickstart

Add the following step to your `.github/workflows/security.yml`:

```yaml
name: Security Audit

on:
  push:
    branches: [ main ]
  pull_request:
    branches: [ main ]

jobs:
  sast:
    name: ast-guard SAST Scan
    runs-on: ubuntu-latest
    permissions:
      security-events: write
      contents: read

    steps:
      - name: Checkout code
        uses: actions/checkout@v4

      - name: Run ast-guard
        uses: ErenYeager1836/ast-guard@v1
        with:
          target: '.'
          format: 'sarif'
          output: 'ast-guard.sarif'
          fail-on: 'HIGH'

      - name: Upload SARIF report to GitHub Code Scanning
        uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: 'ast-guard.sarif'
```

## Inputs

| Input | Default | Meaning |
|---|---|---|
| `target` | `.` | File or directory to scan |
| `format` | `sarif` | `console`, `json` or `sarif` |
| `output` | `ast-guard.sarif` | Report path |
| `severity` | `LOW` | Lowest severity to report |
| `fail-on` | `HIGH` | Fail the step at or above this severity (`NEVER` to always pass) |
| `disable-rules` | | Space-separated rule IDs to turn off |
| `baseline` | | Earlier SARIF/JSON report; findings in it are not reported and cannot fail the step |

Inputs are passed to the scanner through environment variables, never spliced into the shell script, so unusual values (spaces, quotes, `$(...)`) are treated as data.

## Adopting on an existing codebase

Commit a baseline once (`ast-guard . --sarif .ast-guard-baseline.sarif --fail-on NEVER`), then:

```yaml
      - name: Run ast-guard (new findings only)
        uses: ErenYeager1836/ast-guard@v1
        with:
          baseline: '.ast-guard-baseline.sarif'
```
