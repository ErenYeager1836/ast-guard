"""
Baselines: accept the findings that exist today and fail CI only on new ones.

A baseline is any earlier ast-guard report, SARIF or JSON:

    ast-guard src --sarif baseline.sarif --fail-on NEVER   # once, commit it
    ast-guard src --baseline baseline.sarif                # in CI

Findings are matched by fingerprint (rule + path + normalised line text +
occurrence), so moving code up or down a file does not resurface them, while
changing the flagged line itself does: that is new code and deserves a look.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Set

from ast_guard.formatters.sarif import FINGERPRINT_KEY


class BaselineError(ValueError):
    """The baseline file is missing, unreadable or not an ast-guard report."""


def load_baseline(path: str | Path) -> Set[str]:
    p = Path(path)
    try:
        doc = json.loads(p.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise BaselineError(f"baseline file not found: {p}") from None
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as e:
        raise BaselineError(f"cannot read baseline {p}: {e}") from None

    fingerprints: Set[str] = set()
    if isinstance(doc, dict) and isinstance(doc.get("runs"), list):  # SARIF
        for run in doc["runs"]:
            for res in (run or {}).get("results") or []:
                fp = ((res or {}).get("partialFingerprints") or {}).get(FINGERPRINT_KEY)
                if isinstance(fp, str):
                    fingerprints.add(fp)
    elif isinstance(doc, dict) and isinstance(doc.get("findings"), list):  # ast-guard JSON
        for f in doc["findings"]:
            fp = (f or {}).get("fingerprint")
            if isinstance(fp, str) and fp:
                fingerprints.add(fp)
    else:
        raise BaselineError(f"{p} is neither a SARIF file nor an ast-guard JSON report")
    return fingerprints
