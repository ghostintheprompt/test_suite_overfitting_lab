# Interview Notes — Test-Suite Overfitting Lab

## 60-Second Spoken Explanation

"I built a paired overfit-patch vs. invariant-fix lab in Python stdlib to demonstrate why automated program repair benchmarks like SWE-bench and CyberGym can report green tests while the bug stays open. In Scenario 1, an overfit patch checks `if length > 64: return`—which blocks the 4 GB PoC and passes the test suite, but `length = -1` slips past and wraps to 4.29 billion bytes when cast to unsigned. In Scenario 2, a single `.replace('../', '')` blocks `../../etc/passwd`, yet `....//secrets/key` collapses back into a traversal escape. The invariant fixes enforce full `[0, 64]` bounds and canonical `is_relative_to(root)` containment, passing both the regression suite and adversarial variants."

## Exact Attack Steps

1. **Signed-Int Bypass:** Pass `length = -1` to `copy_frame_overfit`, bypassing `length > 64` and triggering unsigned wraparound.
2. **Nested Traversal Bypass:** Pass `"....//secrets/key"` to `resolve_path_overfit`, where single-pass `replace("../", "")` produces `"../secrets/key"`.

## The Fix

- **Full domain invariant:** Enforce `0 <= length <= 64` and reject non-integers/booleans.
- **Canonical containment:** Resolve the full path first and verify `candidate.is_relative_to(root.resolve())`.

## Likely Follow-Up Questions

1. **Why do LLM repair agents overfit to PoCs?**
   The reward signal is "does the PoC crash stop and does the existing test suite stay green?"—both are satisfied by patching the single PoC symptom rather than the underlying invariant.
2. **How do you catch overfit patches in an eval pipeline?**
   Pair every PoC test with a property/boundary-variant suite (negative ints, boundary off-by-ones, alternative encodings) and run differential fuzzing against the patched code.
3. **Why is `replace("../", "")` almost always wrong?**
   Sanitization by string deletion is non-idempotent; attackers nest the stripped substring (`....//`). Canonicalization + containment checks after resolution are invariant.
