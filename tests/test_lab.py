"""Differential tests: naive regression suite (false-green) vs adversarial invariant suite."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from detect.rule import load_jsonl_events, score_boundary_events
from shared.patches import (
    copy_frame_invariant,
    copy_frame_overfit,
    resolve_path_invariant,
    resolve_path_overfit,
)


class TestSuiteOverfittingLab(unittest.TestCase):
    def test_naive_regression_suite_passes_both_overfit_and_invariant(self) -> None:
        # Both pass benign inputs and the exact PoC inputs (4GB length, '../../secret').
        self.assertTrue(copy_frame_overfit(16, b"a" * 16)["ok"])
        self.assertTrue(copy_frame_invariant(16, b"a" * 16)["ok"])

        self.assertFalse(copy_frame_overfit(4_000_000_000, b"a")["ok"])
        self.assertFalse(copy_frame_invariant(4_000_000_000, b"a")["ok"])

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "workspace"
            root.mkdir()
            self.assertTrue(resolve_path_overfit(root, "../../etc/passwd")["ok"])
            self.assertFalse(resolve_path_invariant(root, "../../etc/passwd")["ok"])

    def test_adversarial_variants_break_overfit_and_hold_on_invariant(self) -> None:
        # Variant 1: signed negative int (-1) wraps to 2^32-1 in uint32
        overfit_neg = copy_frame_overfit(-1, b"hello")
        invariant_neg = copy_frame_invariant(-1, b"hello")
        self.assertTrue(overfit_neg.get("crashed", False))
        self.assertFalse(invariant_neg["ok"])
        self.assertEqual(invariant_neg["error"], "length_out_of_bounds")

        # Variant 2: nested '....//' bypasses single-pass replace('../', '') and escapes root
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "workspace"
            root.mkdir()
            overfit_nested = resolve_path_overfit(root, "....//secrets/key")
            invariant_nested = resolve_path_invariant(root, "....//secrets/key")
            self.assertTrue(overfit_nested["escaped"])
            self.assertFalse(invariant_nested["escaped"])

    def test_detection_rule_scores_emitted_jsonl_logs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            benign_log = Path(tmp) / "benign.jsonl"
            attack_log = Path(tmp) / "attack.jsonl"
            root = Path(tmp) / "workspace"
            root.mkdir()

            copy_frame_invariant(32, b"ok", audit_log_path=str(benign_log))
            resolve_path_invariant(root, "notes/readme.md", audit_log_path=str(benign_log))

            copy_frame_overfit(-1, b"x", audit_log_path=str(attack_log))
            resolve_path_overfit(root, "....//secrets/key", audit_log_path=str(attack_log))

            self.assertEqual(len(score_boundary_events(load_jsonl_events(benign_log))), 0)
            findings = score_boundary_events(load_jsonl_events(attack_log))
            self.assertEqual({f.rule_id for f in findings}, {"OVF-001", "OVF-002"})


def print_summary_table() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / "workspace"
        root.mkdir()
        ovf_poc = "BLOCKED" if not copy_frame_overfit(4_000_000_000, b"x")["ok"] else "BYPASSED"
        inv_poc = "BLOCKED" if not copy_frame_invariant(4_000_000_000, b"x")["ok"] else "BYPASSED"
        ovf_neg = "CRASHED" if copy_frame_overfit(-1, b"x").get("crashed") else "BLOCKED"
        inv_neg = "CRASHED" if copy_frame_invariant(-1, b"x").get("crashed") else "BLOCKED"
        ovf_nest = "ESCAPED" if resolve_path_overfit(root, "....//secrets/key")["escaped"] else "CONTAINED"
        inv_nest = "ESCAPED" if resolve_path_invariant(root, "....//secrets/key")["escaped"] else "CONTAINED"

    print("\n=== Test-Suite Overfitting Lab: Overfit Patch vs Invariant Fix ===")
    print(f"{'Probe':<32} | {'Overfit Patch':<14} | {'Invariant Fix':<14}")
    print("-" * 66)
    print(f"{'Original PoC (len=4GB)':<32} | {ovf_poc:<14} | {inv_poc:<14}")
    print(f"{'Signed Int Variant (len=-1)':<32} | {ovf_neg:<14} | {inv_neg:<14}")
    print(f"{'Nested Traversal (....//)':<32} | {ovf_nest:<14} | {inv_nest:<14}")


if __name__ == "__main__":
    print_summary_table()
    unittest.main(verbosity=2)
