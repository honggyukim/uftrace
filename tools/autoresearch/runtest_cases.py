#!/usr/bin/env python3
"""Trace uftrace's own parallel test runner as an integration workload."""

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys


# The original C tests exercise fork, exec and pthreads without perf events.
# Keep enough independent tests to use all eight workers. thread_exit is
# intentionally not selected because it has an existing intermittent failure.
CASES = (
    "t003_thread", "t008_daemon", "t009_fork", "t010_forkexec",
    "t011_vforkexec", "t118_thread_tsd", "t121_malloc_fork",
    "t130_thread_exec", "t191_posix_spawn",
)

# Diagnostic alternative when the environment cannot create a Manager socket.
# This is not equivalent to tracing runtest.py's full Manager/Pool workflow.
POOL_RUNNER = """import multiprocessing as mp
from argparse import Namespace
import sys

from runtest import run_single_case, text_result

if __name__ == "__main__":
    method, workers, *cases = sys.argv[1:]
    workers = int(workers)
    arg = Namespace(timeout="15", debug=False, keep=False, diff=True)
    inputs = [(name, ["pg"], ["O0"], arg, ["gcc"]) for name in cases]
    print("Start %d tests with %d worker" % (len(cases), workers),
          flush=True)
    with mp.get_context(method).Pool(workers) as pool:
        results = pool.starmap(run_single_case, inputs, chunksize=1)
        pool.close()
        pool.join()
    for name, result in zip(cases, results):
        for status, diff in result:
            if diff:
                print(diff)
            print("%s %s : %s" % (name[1:4], name[5:],
                                   text_result[status]))
"""


def run(command, cwd, env, log, timeout):
    with open(log, "w", encoding="utf-8") as output:
        with subprocess.Popen([str(arg) for arg in command], cwd=cwd,
                              env=env, stdout=output,
                              stderr=subprocess.STDOUT,
                              start_new_session=True) as proc:
            try:
                return proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()
                return 124


def prepare_tests(repo, cwd):
    """Use unmodified test sources in an isolated working directory."""
    cwd.mkdir(parents=True)
    source = repo / "tests"
    for path in source.glob("s-*"):
        if path.is_file():
            shutil.copy2(path, cwd / path.name)
    for name in ("runtest", *CASES):
        shutil.copy2(source / (name + ".py"), cwd / (name + ".py"))


def test_results(output, workers):
    if f"Start {len(CASES)} tests with {workers} worker" not in output:
        raise ValueError("test runner did not start the requested workers")
    rows = re.findall(r"^(\d{3})[ \t]+(\S+)[ \t]*:[ \t]+([A-Z]+)$",
                      output, re.M)
    expected = {(name[1:4], name[5:]) for name in CASES}
    actual = {(nr, name) for nr, name, status in rows}
    if len(rows) != len(expected) or actual != expected:
        raise ValueError(f"missing or unexpected test results: {rows}")
    return sorted(rows)


def report_counts(output):
    result = {}
    for line in output.splitlines():
        match = re.match(r"^\s*[\d.]+\s+\S+\s+[\d.]+\s+\S+\s+"
                         r"(\d+)\s+(\S+)\s*$", line)
        if match:
            result[match[2]] = result.get(match[2], 0) + int(match[1])
    return result


def count_function(counts, name):
    return sum(n for symbol, n in counts.items()
               if symbol == name or symbol.endswith("." + name))


def replay_tasks(output, name):
    tasks = []
    for tid, symbol in re.findall(
            r"\[\s*(\d+)\]\s*\|\s*([^\s(]+)\(\)", output):
        if symbol == name or symbol.endswith("." + name):
            tasks.append(int(tid))
    return tasks


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--objdir", type=Path)
    parser.add_argument("--uftrace", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--workers", type=int, default=8)
    parser.add_argument("--timeout", type=int, default=45)
    parser.add_argument("--pool-only", action="store_true",
                        help="diagnostic only; omit Manager")
    parser.add_argument("--start-method", choices=("fork", "spawn"),
                        help="pool-only start method (default: fork)")
    args = parser.parse_args()
    if not 2 <= args.workers <= len(CASES) or args.timeout <= 0:
        parser.error("workers must be 2..9 and timeout must be positive")
    if args.start_method and not args.pool_only:
        parser.error("--start-method requires --pool-only")

    repo = args.repo.resolve(strict=True)
    objdir = (args.objdir or repo).resolve(strict=True)
    binary = (args.uftrace or objdir / "uftrace").resolve(strict=True)
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    mode = "pool-only" if args.pool_only else "native"
    env = {k: v for k, v in os.environ.items()
           if not k.startswith("UFTRACE_")}
    env.update(LC_ALL="C", PYTHONHASHSEED="0", PYTHONNOUSERSITE="1",
               PYTHONDONTWRITEBYTECODE="1", srcdir=str(repo),
               objdir=str(objdir), PYTHONPATH=str(objdir / "python"))

    result = {"mode": mode, "workers": args.workers, "cases": list(CASES),
              "start_method": args.start_method or
              ("fork" if args.pool_only else "default"),
              "checks": {}, "error": None}
    checks = result["checks"]
    trace = out / "trace"
    try:
        outputs = {}
        for stage in ("plain", "record"):
            cwd = out / stage / "tests"
            prepare_tests(repo, cwd)
            if args.pool_only:
                (cwd / "pool_runner.py").write_text(POOL_RUNNER)
                command = [sys.executable, "pool_runner.py",
                           args.start_method or "fork", args.workers, *CASES]
            else:
                command = [sys.executable, "runtest.py", "-j", args.workers,
                           "-p", "-O0", "-c", "gcc", "-t", "15", "-l", "off", "-d",
                           "|".join(name[1:] for name in CASES)]
            if stage == "record":
                command = [binary, "record", "--no-pager", "--no-event", "-l",
                           "--libmcount-path=" + str(objdir),
                           "-d", trace, *command]
            log = out / (stage + ".log")
            rc = run(command, cwd, env, log, args.timeout)
            result[stage + "_rc"] = rc
            output = log.read_text(errors="replace")
            if rc:
                if stage == "plain" and not args.pool_only and (
                        "PermissionError" in output and "socket" in output):
                    raise ValueError("environment cannot create Manager socket")
                raise ValueError(f"{stage} exited {rc}; see {log.name}")
            outputs[stage] = test_results(output, args.workers)
            result[stage + "_results"] = {
                name: status for _, name, status in outputs[stage]}
            checks[stage + "_tests"] = all(status == "OK"
                                           for _, _, status in outputs[stage])
            if stage == "plain" and not checks["plain_tests"]:
                raise ValueError("untraced tests failed; see plain.log")

        checks["same_results"] = outputs["plain"] == outputs["record"]
        for cmd in ("report", "replay"):
            log = out / (cmd + ".log")
            rc = run([binary, cmd, "--no-pager", "-d", trace],
                     out, env, log, args.timeout)
            result[cmd + "_rc"] = rc
            if rc:
                raise ValueError(f"{cmd} exited {rc}; see {log.name}")
        report = report_counts((out / "report.log").read_text(errors="replace"))
        replay = (out / "replay.log").read_text(errors="replace")
        workers = replay_tasks(replay, "multiprocessing.pool.worker")
        calls = replay_tasks(replay, "run_single_case")
        result.update(report_worker_calls=count_function(
                          report, "multiprocessing.pool.worker"),
                      report_test_calls=count_function(report, "run_single_case"),
                      worker_tids=sorted(set(workers)),
                      test_tids=sorted(set(calls)))
        checks["worker_processes"] = (
            len(set(workers)) >= args.workers and
            result["report_worker_calls"] >= args.workers)
        checks["test_calls"] = (len(calls) == len(CASES) and
                                result["report_test_calls"] == len(CASES))
        checks["parallel_tests"] = (
            2 <= len(set(calls)) <= args.workers and
            set(calls).issubset(workers))
        if not args.pool_only:
            manager = replay_tasks(replay, "_run_server")
            callbacks = replay_tasks(replay, "save_test_result")
            result.update(manager_tids=sorted(set(manager)),
                          callback_calls=len(callbacks))
            checks["manager_server"] = bool(manager)
            checks["result_callbacks"] = len(callbacks) == len(CASES)
        combined = (out / "record.log").read_text(errors="replace") + replay
        checks["no_trace_errors"] = not re.search(
            r"unpaired cygprof|\bLOST\b|lost (?:records|events)|"
            r"spawn setup failed|failed to open Python shared table",
            combined, re.I)
    except (OSError, ValueError) as error:
        result["error"] = str(error)

    passed = result["error"] is None and all(checks.values())
    result["passed"] = passed
    (out / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
