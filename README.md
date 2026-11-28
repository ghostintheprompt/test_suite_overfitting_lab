# Test-Suite Overfitting Lab

Paired overfit-patch vs. invariant-fix laboratory demonstrating why AI-generated security patches pass unit tests (SWE-bench / CyberGym style) while leaving the underlying vulnerability class exploitable, using Python stdlib only.

## CWE / OWASP Mapping

- **CWE-190 / CWE-195:** Integer Overflow / Signed-to-Unsigned Conversion Error
- **CWE-22:** Improper Limitation of a Pathname to a Restricted Directory (Path Traversal)

## What This Proves

1. **Signed-Int Length Overfit (`copy_frame_overfit` vs `copy_frame_invariant`):** Blocking `length > 64` passes the 4 GB PoC regression test, but `length = -1` bypasses the check and wraps to `4,294,967,295` bytes in `uint32`. Enforcing `0 <= length <= 64` and integer type safety closes the class.
2. **String-Replace Traversal Overfit (`resolve_path_overfit` vs `resolve_path_invariant`):** Stripping `../` once blocks `../../etc/passwd`, but `....//secrets/key` collapses into `../secrets/key` and escapes the root. Canonicalizing first and asserting `is_relative_to(root)` closes the class.
3. **Telemetry Detection (`detect/rule.py`):** Flags out-of-bounds length probes (`OVF-001`) and traversal sequences (`OVF-002`) in emitted JSONL logs.

## What This Does NOT Prove (Limits)

- Simulates C `uint32` wraparound in Python using `ctypes.c_uint32` rather than compiling and crashing a native C binary.
- Evaluates two canonical patch-overfitting classes rather than running an LLM repair benchmark end to end.

## How to Run

```bash
make test
```
