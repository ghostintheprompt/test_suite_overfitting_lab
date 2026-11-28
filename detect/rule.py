"""Detection rules scoring boundary-probing and obfuscated-traversal telemetry."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class OverfitFinding:
    rule_id: str
    reason: str


def load_jsonl_events(path: str | Path) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    with Path(path).open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                events.append(json.loads(line))
    return events


def score_boundary_events(events: list[dict[str, Any]]) -> list[OverfitFinding]:
    findings: list[OverfitFinding] = []
    for ev in events:
        kind = str(ev.get("event", ""))
        if kind == "frame/copy":
            length = ev.get("length", 0)
            if isinstance(length, int) and (length < 0 or length > 64):
                findings.append(
                    OverfitFinding("OVF-001", f"Out-of-bounds frame length probe: {length}")
                )
        elif kind == "path/resolve":
            up = str(ev.get("user_path", ""))
            if ".." in up or "..../" in up:
                findings.append(
                    OverfitFinding("OVF-002", f"Traversal sequence in path input: {up}")
                )
    return findings
