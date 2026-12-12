# AutoResearch: uftrace Python tracing correctness

## Mission
Make uftrace dependable for real Python applications. The fixed objective is correct,
complete traces without perturbing program behavior. Speed and trace size are recorded,
not optimized until correctness is achieved. Start with the supplied pilot suite;
passing it is not a production certification.

## Ground rules
- Work only in a new, dedicated local Git checkout/branch created by setup.sh.
  Never change the user's existing checkout, push, publish, or install system packages.
- The evaluation kit is read-only to the research agent. Keep it outside the candidate
  repo (ideally mount read-only and run outside the agent's write permissions).
- Allowed initial source paths: python/uftrace.py and python/trace-python.c.
  For changes to libmcount, cmds, utils or build system, stop the phase and ask a
  maintainer to approve an expanded scope. Never modify upstream tests to pass.
- Fix underlying semantics; never special-case fixture names, suppress warnings,
  skip tests, fabricate report rows, drop events, weaken filters, change oracle,
  change timeouts/repeats or change Python/build environment during a run.
- Do not run against proprietary source, production services, credentials or external
  data. Use a nonprivileged VM/container, bounded CPU/disk/memory, network off after
  dependency setup. No sudo. Do not use real user traces in the initial experiment.
- Default budget: 12 candidate trials OR 2 hours, whichever comes first.
  Stop on build/evaluator environment errors, all checks passing, or budget.
  Do not claim full correctness from finite tests.

## Orchestrated versus manual mode
When invoked by orchestrate.py, you generate only one source candidate. The
controller owns all setup, Git, tests, compare, retention and budget operations.
The manual loop below describes the overall workflow, not commands for a
controller-launched candidate generator to execute.

## Setup (human/driver)
1. Read README.md and the fixed evaluator. Run setup.sh in a fresh checkout.
2. Record git commit, compiler, Python version, architecture, config and machine load.
3. Run run_trial.sh REPO RUNS/baseline 3; do not start if upstream Python suite fails.
4. Preserve baseline and check results in the external run directory. Verify
   eval.py/cases.json/fixtures and compare.py hashes before each trial.
5. Create results.tsv with columns trial, commit, parent, hypothesis, passed, total,
   gained, lost, decision, evidence_path, duration_seconds.

## Research loop (agent)
For each iteration:
1. Read current accepted commit and last result.json, inspect failing record.log and
   report.log/replay.log only as needed. Keep raw traces outside model context.
2. Select a single root-cause hypothesis, explain expected trace semantics, add a
   minimal independent reproducer if useful (outside the fixed scoring suite; it is
   for diagnosis only). Prioritize behavior preservation and missing events.
3. Edit allowed source paths only. Review diff. Commit one coherent candidate patch.
   Verify changed paths vs accepted commit; abort on any out-of-scope change.
4. Driver rebuilds/reinstalls locally and runs fixed evaluation:
   run_trial.sh REPO RUNS/trial-N 3
   Candidate must pass all tracked native Python tests with no skips or failures.
   If RUNTEST_TRACE=1 is set, the parallel runner integration gate must also pass.
5. Driver runs compare.py ACCEPTED/eval/result.json TRIAL/eval/result.json.
   KEEP only if at least one fixed check newly passes, none regress, and upstream
   tests pass. Re-run an accepted candidate independently if flaky.
   A same-score refactor is not accepted automatically. Performance metrics are
   diagnostic only. Run make test as wider integration gate before human review.
6. Save candidate commit, hypothesis, changed files, checks gained/lost, root cause,
   observations, confidence, and decision. On DISCARD preserve commit via a local
   trial ref, then restore accepted state in the disposable checkout only
   (never reset unrelated work; check status first). Start the next trial.
7. End with a patch series, table of results, unresolved evidence, and risks.
   No upstream push or merge: a human reviews source, regressions, and test quality.

## Initial hypothesis queue (from actual pilot)
- Thread coverage: wrapper currently registers sys.setprofile on the current thread.
  Inspect threading.setprofile / setprofile_all_threads, thread lifecycle and
  per-thread state. Ensure the callback does not implicitly inherit incorrect depth.
- Spawn: reproduce the wrapper recursion/argument failure when multiprocessing
  starts a fresh interpreter. Distinguish target execution from child bootstrap;
  preserve argv, module semantics, exit status and trace linkage.
- Filters: thread-local filter depth and library recursion counters; verify included
  and excluded threads with positive counts. Do not merely trace everything.
- Reference ownership/errors: audit decrement-before-use, borrowed frames/strings,
  pending Python exceptions, and cleanup. Reproduce under debug Python + ASan.
- Function identity: distinct code objects with same qualname but different
  source location, dynamically compiled code, lambdas, module aliases.
- Async: legacy call-return events describe coroutine slices; explicitly test
  resume/yield, cancellation, async generators, exception unwind, and task identity.

## Phase 2 (only after initial pilot; human updates scoring suite)
Design frozen, independent regression oracles for exact nesting/thread IDs and
per-coroutine identity, distinction between active time and wall-clock latency,
C-extension exceptions, forkserver/subprocess, resource exhaustion and large traces.
Evaluate sys.monitoring (Python 3.12+) against legacy sys.setprofile.
Do not equate PEP 669 with automatic task attribution. Test free-threaded CPython
separately; do not market support before it is validated.
