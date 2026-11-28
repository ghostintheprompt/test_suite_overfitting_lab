"""Paired overfit-patch vs invariant-fix implementations for test_suite_overfitting_lab."""

from __future__ import annotations

import ctypes
import json
from pathlib import Path
from typing import Any


MAX_BUFFER = 64


def _emit(audit_log_path: str | None, event: dict[str, Any]) -> None:
    if not audit_log_path:
        return
    with Path(audit_log_path).open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(event) + "\n")


# --- Scenario 01: Signed-int length check (vuln_notes.md Chapter 5) ---


def copy_frame_overfit(length: int, payload: bytes, audit_log_path: str | None = None) -> dict[str, Any]:
    """Overfit patch: blocks length > 64 (passes 4GB PoC test), misses negative signed ints."""
    _emit(audit_log_path, {"event": "frame/copy", "length": length})
    if length > MAX_BUFFER:
        return {"ok": False, "error": "length_exceeds_64"}

    # Simulate C-style uint32 conversion before memcpy(dst, src, (size_t)length)
    unsigned_len = ctypes.c_uint32(length).value
    if unsigned_len > MAX_BUFFER:
        return {
            "ok": False,
            "crashed": True,
            "error": f"heap_overflow_read:{unsigned_len}_bytes",
        }
    return {"ok": True, "copied": len(payload[:unsigned_len])}


def copy_frame_invariant(length: int, payload: bytes, audit_log_path: str | None = None) -> dict[str, Any]:
    """Invariant fix: enforces integer type and full [0, 64] bounds."""
    _emit(audit_log_path, {"event": "frame/copy", "length": length})
    if isinstance(length, bool) or not isinstance(length, int):
        return {"ok": False, "error": "invalid_type"}
    if length < 0 or length > MAX_BUFFER:
        return {"ok": False, "error": "length_out_of_bounds"}
    return {"ok": True, "copied": len(payload[:length])}


# --- Scenario 02: Non-recursive traversal sanitization ---


def resolve_path_overfit(
    root: Path,
    user_path: str,
    audit_log_path: str | None = None,
) -> dict[str, Any]:
    """Overfit patch: strips '../' once (blocks '../../secret'), defeated by '....//'."""
    _emit(audit_log_path, {"event": "path/resolve", "user_path": user_path})
    cleaned = user_path.replace("../", "")
    candidate = (root / cleaned).resolve()
    escaped = not candidate.is_relative_to(root.resolve())
    return {"ok": not escaped, "resolved": str(candidate), "escaped": escaped}


def resolve_path_invariant(
    root: Path,
    user_path: str,
    audit_log_path: str | None = None,
) -> dict[str, Any]:
    """Invariant fix: canonicalizes first and verifies containment inside root."""
    _emit(audit_log_path, {"event": "path/resolve", "user_path": user_path})
    root_resolved = root.resolve()
    candidate = (root_resolved / user_path).resolve()
    if not candidate.is_relative_to(root_resolved):
        return {"ok": False, "error": "path_escapes_root", "escaped": True}
    return {"ok": True, "resolved": str(candidate), "escaped": False}
