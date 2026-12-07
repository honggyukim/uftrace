# Orchestrator integration smoke test (2026-12-08)

Environment: Debian x86-64, GCC 14.2, CPython 3.12.16; upstream
676655da61714dffe95462640130c0a4fff264f1. A deterministic mock model CLI, not a
live paid model, edited python/uftrace.py to register a thread profiling callback.
One trial, one repeat per case; the result was:
- Baseline: 28/37 (upstream Python suite 12/12).
- Candidate: 27/37 (upstream Python suite 12/12; thread decode regressed).
- Decision: DISCARD (0 newly passing, 1 regression).
- Accepted HEAD remained the original upstream SHA.
- The rejected candidate was retained as a separate local commit.
The naive patch is deliberately NOT part of the published source. This is evidence
that the controller executes and rejects a regression even when the existing
upstream Python test suite passes. Real model authentication and billing are
environment-specific and were not exercised.
