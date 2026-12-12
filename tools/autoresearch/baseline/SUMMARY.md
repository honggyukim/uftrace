# Actual pilot baseline (2026-12-08)

- Source: 676655da61714dffe95462640130c0a4fff264f1
- Python: Python 3.12.16
- Platform: x86_64 Linux
- Compiler: gcc (Debian 14.2.0-19) 14.2.0
- uftrace: uftrace  ( x86_64 python3 perf sched )
- Evaluation: 84/111 checks; 3 repetitions per case
- Upstream Python tests: 12/12 passed
- Optional native tracing dependencies absent; the scope is Python tracing.

| Case | Passed | Total |
|---|---:|---:|
| basic | 12 | 12 |
| recursion | 9 | 9 |
| exception | 12 | 12 |
| native | 12 | 12 |
| threads | 6 | 12 |
| async | 9 | 9 |
| fork | 12 | 12 |
| spawn | 0 | 12 |
| stress | 9 | 9 |
| filter | 3 | 12 |

Threads: worker and leaf events absent even though application output is correct.
Spawn: wrapper re-entry fails on filename spawn and reports unpaired exit; see record.log.
Filter: no trace data because target is on an untraced thread.
Async: leaf counts pass but ar_coro reports 24 segments, not four logical coroutine invocations. Full logical task semantics are not assessed.
This is a triage baseline, not proof of broad stability. The paths in logs belong to the original isolated run.
