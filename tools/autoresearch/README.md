# uftrace Python tracing AutoResearch starter kit

## Objective

This starter kit lets a coding agent modify uftrace's Python tracing
implementation and repeatedly verify improvements in program behavior and
trace correctness using an independent evaluator. It adapts Karpathy's
[autoresearch](https://github.com/karpathy/autoresearch) workflow (fixed
evaluation, modification, experimentation, and acceptance or rejection)
to system software reliability research.

## Quick start

Prepare Linux x86-64, Git, a C/C++ toolchain, GNU make, pkg-config,
Python 3 development headers, and the matching interpreter. For example,
on Ubuntu install build-essential, pkg-config, and python3-dev, with
optional libelf-dev and libdw-dev packages. An administrator should
install the development packages matching the Python version separately.
Run as an ordinary user; no GPU is required. Compare performance with
the same CPU, Python version, workload, and build options.

For the standalone kit:

```bash
unzip uftrace-python-autoresearch.zip
cd uftrace-autoresearch
# Create a fresh, dedicated checkout at the pinned upstream baseline.
bash setup.sh ../uftrace-research
# Establish the initial baseline (three repetitions by default).
bash run_trial.sh ../uftrace-research ../runs/baseline 3
```

The evaluator requires only the Python standard library. Verify that
uftrace was built with Python support by checking for python3 in
`uftrace --version` and the installed uftrace_python.so. The current
upstream configure script may incorrectly display libpython as OFF in
non-TTY output, so do not rely on that line alone. When using a custom
Python installation, preserve its pkg-config search path and
LD_LIBRARY_PATH. Trials are blocked if tracked files in the existing
checkout have uncommitted changes.

## Running a coding agent (default budget: 12 trials or 2 hours)

Set the coding agent's working directory to ../uftrace-research and
have it read program.md from this kit. For example:

```bash
KIT="$(pwd)"
cd ../uftrace-research
codex
# Prompt: Read ../uftrace-autoresearch/program.md and follow it.
# Use ../runs/baseline as accepted evaluation; start with threads.
```

Claude Code can use the same program.md. Before running an agent
non-interactively, the administrator should define its permissions, cost
limits, and the external driver's time limit.

In addition to manual agent execution, orchestrate.py automates model
invocation and Git acceptance or rejection (see Fully unattended
execution below). Prefer granting write access only to the research
source and keeping the evaluator in a separate read-only location.

## Native regression tests

The regular uftrace test runner now covers the short Python regressions.
Build uftrace with Python support and run these commands from the repository
root:

```bash
make pytest
cd tests
./runtest.py -P -j1 -t 35 'multiprocessing'
./runtest.py -j1 -p -O0 -c gcc 'thread|fork|spawn|daemon'
```

The Python suite includes fork and nested spawn, module invocation, child
and parent termination, shared symbol table growth, threading, asyncio,
exceptions, filters, source locations, encoding, script namespaces and
failed symbol/debug file writes.
The trial driver requires all tracked Python tests to pass, including the
original 12. It checks the printed count because the native runner can
exit successfully even when a test fails. Set `TEST_JOBS` to enable parallel
test execution; the default is one worker.

The fixed pilot workload and score remain unchanged for historical
comparison. The standalone comparison scripts also remain available for
larger stress workloads, fault injection, raw logs and before/after
measurements. The C smoke test above is useful for wider regressions but
is not part of the Python acceptance gate.

## Trace the parallel test runner itself

A more realistic integration workload traces the original `runtest.py`,
including its Manager server, eight Pool workers, result callbacks, and
nested uftrace invocations. It runs nine existing native C cases once
with GCC, `-pg`, and `-O0` rather than the full compiler matrix:

```bash
python3 tools/autoresearch/runtest_cases.py --repo . \
    --out /tmp/runtest-trace
```

The script copies the unmodified runner and selected fixtures into separate
working directories and checks the untraced and traced test results,
report/replay decoding, worker TIDs and exact test function call counts.
Both runs must pass all nine tests. A mismatch is a failure even when
runtest.py returns zero. Raw logs, trace files and result.json are kept
in the output directory. Use `--workers` to change the worker count, or
`--objdir` for a different compatible build directory.

The native mode needs a working multiprocessing Manager socket. In a
restricted environment, use the explicit diagnostic alternative:

```bash
python3 tools/autoresearch/runtest_cases.py --repo . \
    --pool-only --start-method fork --out /tmp/runtest-fork
python3 tools/autoresearch/runtest_cases.py --repo . \
    --pool-only --start-method spawn --out /tmp/runtest-spawn
```

The alternative uses the same nine `runtest.run_single_case()` calls
in a real eight-worker Pool, but does not exercise the Manager or its
result callbacks. Native mode never silently falls back to pool-only.

On the Phase 3 and Phase 5 builds, the diagnostic untraced workloads
passed 9/9, but the traced workloads passed 5/9. The forkexec, vforkexec,
thread_exec and posix_spawn tests produced extra startup calls in the
nested trace. Phase 5 recovered all eight spawn worker traces and nine
test calls, compared with none on Phase 3. The native Manager workflow
could not be validated in that environment because socket creation was
denied even without tracing.

Set `RUNTEST_TRACE=diagnostic` when running run_trial.sh or
orchestrate.py to collect integration results without changing the
original pilot acceptance decision. Set `RUNTEST_TRACE=1` to make the
native integration workload an additional strict acceptance gate.
Keep the strict gate opt-in until the nested tracing issue is resolved.
Neither mode changes the original 111-check pilot score.

## Fixed evaluation contract

- `eval.py`: Runs the same workload with normal Python and uftrace
  record. Checks the result marker and exit status, successful report
  and replay, selected data-loss and error warnings, and exact call
  counts for specified functions.
- `cases.json`: Ten standard-library workloads and expected results.
- `compare.py`: Compares only identical evaluation configurations.
  Returns KEEP when at least one additional check passes and no
  previously passing check is lost. Timed-out tests count as failures;
  candidates without improvement are deferred or rejected.
- `run_trial.sh`: Builds and installs locally, runs the existing
  upstream Python tests, and performs the pilot evaluation.
- `fixtures/workload.py`: Test-only workload. Agents must not modify it.
- `baseline/`: Actual baseline results collected during the initial
  evaluation (see the environment details below).

Each trial stores its result JSON, raw stdout and stderr, trace,
report, and replay separately. The default is three repetitions with a
35-second timeout per evaluation command (builds have separate limits).
Several hundred MB of disk space may be required. Set a retention
policy and disk limit separately for long-running experiments.

Example comparison:

```bash
python3 compare.py ../runs/baseline/eval/result.json ../runs/trial-001/eval/result.json
```

## Evaluation limitations

The initial suite's native case is a smoke test for Python builtins,
C-call events, and exception paths; it does not guarantee tracing of
all internal C/C++ functions. The async case checks ordinary call
counts only, not coroutine active time, wait latency, or task identity.

Aggregating report entries by function-name suffix cannot reliably
distinguish different code objects with the same name. Dedicated
symbol identity verification is planned for Phase 2.

Successful report and replay do not establish that the entire call
tree is correct. ASan, real-world project validation, and the full
upstream C/C++ test suite are separate steps. Passing every check
completes only the pilot, not production validation.

## Production-oriented regression comparison

`production_cases.py` is an independent standard-library test suite. It
checks mixed include/exclude filters, module renaming inside a traced
function, exit status validation, and the target's `__main__` namespace.
It also covers coroutine cancellation, thread pool calls, C exceptions,
and deep recursion. Coroutine counts are still execution segments, not
logical task counts. The suite does not change the fixed pilot score.

Build and install the baseline and candidate with matching compiler and
Python settings into separate directories. For example, from a checkout
containing the candidate and these tests:

```bash
ROOT="$PWD"
git worktree add --detach ../uftrace-before \
    901ee8c738317273a3825d414d532f8139a4fc19
(
    cd ../uftrace-before
    ./configure --prefix="$PWD/.install"
    make -j4
    make install
)
./configure --prefix="$ROOT/.install"
make -j4
make install

python3 tools/autoresearch/production_cases.py \
    --before ../uftrace-before/.install/bin/uftrace \
    --after "$ROOT/.install/bin/uftrace" \
    --out ../production-results
```

The baseline is expected to fail four tests; the candidate should pass
all six. The script exits nonzero if the candidate fails. Omit
`--out` to use automatically removed temporary directories, or provide
a new directory to retain plain, record, report, replay, metrics, and
raw trace files. Use `--uftrace PATH` to test a single build.

For a bounded microbenchmark, run 300,000 calls per trial and compare
median end-to-end record time using the same binaries:

```bash
python3 tools/autoresearch/production_cases.py \
    --before ../uftrace-before/.install/bin/uftrace \
    --after "$ROOT/.install/bin/uftrace" \
    --case hot_calls --repeat 3
```

The benchmark verifies the result and recorded call count on each run.
Timing is diagnostic, not a correctness gate; it includes process
startup and trace recording. The benchmark is excluded from the default
suite. Use `--case NAME` to select individual tests.

Logical asyncio task attribution remains open; this suite is not a
production certification.

## Spawn regression comparison

`spawn_cases.py` checks that CPython multiprocessing spawn workers and
grandchildren produce Python records on distinct TIDs, even if the
application changes cwd or PYTHONPATH. It also exercises module entry
points, concurrent symbol/debug table growth (7,500 unique functions),
and normal and fatal process termination.

Build and install the Phase 3 baseline
(`d3e084ddca2bac9cba4b65be4878067387ba1328`) and the candidate into
separate prefixes, as above. Then run:

```bash
python3 tools/autoresearch/spawn_cases.py \
    --before /path/to/before/bin/uftrace \
    --after /path/to/after/bin/uftrace \
    --out ../spawn-results
```

A baseline failure does not fail the comparison; a candidate failure
does. Use `--uftrace PATH` for a single build and `--case NAME` to select
a workload. The default temporary directories are removed unless
`--out` is supplied.

The spawn bootstrap wraps CPython's multiprocessing launch helper,
preserving the executable and interpreter arguments and prepending
tracing initialization to its standard -c command. This does not
instrument arbitrary Python subprocesses or forkserver workers.
The original fixed evaluator remains unchanged.

## Expansion plan

1. Phase 1: Fix the failing thread, spawn, and thread-filter cases.
   Pass the original 12 Python tests and all 37 new checks across
   three repetitions.
2. Phase 2: Test a matrix of CPython versions, ASan/UBSan, fault
   injection, exact call graphs, task-aware oracles, same-name symbols,
   and native extensions.
3. Phase 3: Expand to FastAPI/MemMachine, NumPy/PyTorch, and vLLM.
   Run stress tests lasting 30 minutes to 24 hours and record workload
   parity, trace loss, trace size, and overhead.
4. Phase 4: Compare the sys.monitoring backend with the legacy backend,
   develop on-demand tracing, compact reports, and agent skills, and
   experiment with actual AutoResearch bottleneck analysis.

Sources: [uftrace](https://github.com/namhyung/uftrace),
[Python tracing implementation](https://github.com/namhyung/uftrace/blob/master/python/trace-python.c),
[PEP 669](https://peps.python.org/pep-0669/).

## Fully unattended execution (orchestrate.py)

The script automates model invocation, candidate file validation,
committing in an isolated checkout, building and installing, running
existing tests and the fixed evaluator, keeping or discarding
candidates, and fast-forwarding the accepted ref.

The default model CLI is an authenticated Codex CLI. The user manages
model invocation costs and runtime limits in the operating environment.
GitHub credentials are not required; the runner does not push or open
pull requests.

When the kit is located at tools/autoresearch/ in the repository, run
the following from the repository root:

```bash
# Create a new research run directory outside the source checkout.
python3 tools/autoresearch/orchestrate.py \
  --source "$PWD" --run-dir ../uftrace-run-001 \
  --trials 12 --budget-minutes 120 --agent-minutes 8 --repeat 3
```

To specify a Codex model, add `--model MODEL`. For a different CLI,
provide an adapter as a JSON array. The adapter must read the prompt
from stdin, edit only the two allowed source files in the current
working directory, and exit. For example:

```bash
--agent-command-json '["/path/to/agent-wrapper"]'
```

Shell strings are not executed. Use `--baseline-only` to validate the
baseline evaluation environment without running the model.
To start a new research run from a previously accepted repository,
set `--source` to the previous run's accepted/ directory and specify
a new `--run-dir`.

### Run directory layout

```
run-dir/
  fixed/                  # immutable evaluator snapshot + hashes
  manifest.json
  accepted/               # local autoresearch/accepted branch
  baseline/trial/eval/     # initial score / raw logs
  trial-001/
    agent/                 # untrusted separate worker clone
    agent.log, prompt.txt
    candidate/             # clean evaluator checkout
    patch.diff
    evaluation/trial/eval/
    decision.json          # KEEP or DISCARD, gained/lost
  results.tsv
  summary.json
```

- Worker commits, renames, new files, and out-of-scope edits are
  rejected. Only the two existing Python source files are copied into
  a fresh evaluator clone. No worker Git metadata, executable or
  configuration files, or generated artifacts are used by the
  evaluator.
- The accepted ref advances only by fast-forward. Rejected candidate
  commits and logs remain in their own checkouts. The runner does not
  reset source work or force-push.
- Fixed program and evaluation files are hashed before and after each
  stage. Every candidate must pass all tracked native
  Python tests on the baseline, including the original 12. Acceptance is determined by the score and individual
  check regressions, not by the agent's claimed result.
- A nonzero model CLI exit status stops the run, avoiding repeated
  attempts after authentication or quota expires. Build and test
  commands and model invocations have individual time limits. An
  overall budget is enforced for starting trials and evaluation. Use
  cgroup or VM-level process limits for a hard deadline and to clean
  up descendants that create new sessions.
- The runner expects a trusted model implementation, not adversarial
  native code. File permissions and hashes are not a complete
  security boundary. Use separate OS identities or per-stage
  containers, a read-only evaluator mount, no secrets in the worker,
  no arbitrary MCP connections, no network access except for the
  model connection, and disk, memory, and CPU quotas. Candidate C
  code runs during evaluation and is untrusted. Do not use the
  orchestrator on production or proprietary systems.
- A KEEP decision is a pilot result, not a release decision. Human
  source review, sanitizers, and the native regression suite are
  required before upstream submission.

For a reproducible baseline, use commit
`676655da61714dffe95462640130c0a4fff264f1` or the kit-containing branch
derived from it. See `baseline/SUMMARY.md` for the actual initial
evaluation and its limitations.
