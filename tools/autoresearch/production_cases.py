#!/usr/bin/env python3
"""Compare production-oriented Python tracing regressions on two builds."""

import argparse
from contextlib import nullcontext
import json
import os
from pathlib import Path
import re
import signal
import statistics
import subprocess
import sys
import tempfile
import time


CASES = {
    "mixed_filters": (
        """def ar_leaf():
    return 1

def ar_excluded():
    return ar_leaf()

def ar_allowed():
    return ar_excluded() + ar_leaf()

print("RESULT", ar_allowed())
""",
        ["-F", "ar_allowed", "-N", "ar_excluded"],
        "RESULT 2",
        {"ar_allowed": 1, "ar_excluded": 0, "ar_leaf": 1},
    ),
    "renamed_module": (
        """def ar_inside():
    return 1

def ar_outside():
    return 2

def ar_outer():
    global __name__
    ar_inside()
    __name__ = "renamed"

ar_outer()
__name__ = "__main__"
print("RESULT", ar_outside())
""",
        ["-F", "ar_outer"],
        "RESULT 2",
        {"ar_outer": 1, "ar_inside": 1, "ar_outside": 0},
    ),
    "exit_status": (
        """import os

class Index:
    def __index__(self):
        return 0

for status in ("invalid", 2**100):
    try:
        os._exit(status)
    except (TypeError, OverflowError):
        print("REJECTED", flush=True)
    else:
        raise AssertionError("os._exit accepted an invalid status")

def ar_before_exit():
    print("RESULT OK", flush=True)

ar_before_exit()
uftrace_python = None
os._exit(Index())
""",
        [],
        "REJECTED\nREJECTED\nRESULT OK",
        {"ar_before_exit": 1},
    ),
    "main_namespace": (
        """import __main__
import pickle

assert __main__.__dict__ is globals()
assert __spec__ is None and __package__ is None
wrapper_names = {"uftrace_python", "run_script", "pathname", "threading"}
assert not wrapper_names & globals().keys()

def ar_main():
    return 42

assert pickle.loads(pickle.dumps(ar_main)) is ar_main
print("RESULT", ar_main())
""",
        [],
        "RESULT 42",
        {"ar_main": 1},
    ),
    "async_thread_cancel": (
        """import asyncio

def ar_worker(value):
    try:
        [].index(value)
    except ValueError:
        return value

def ar_finally():
    return 1

async def ar_wait(started):
    try:
        started.set()
        await asyncio.Event().wait()
    finally:
        ar_finally()

async def main():
    started = asyncio.Event()
    task = asyncio.create_task(ar_wait(started))
    await started.wait()
    task.cancel()
    try:
        await task
    except asyncio.CancelledError:
        pass
    values = await asyncio.gather(
        *(asyncio.to_thread(ar_worker, i) for i in range(32))
    )
    print("RESULT", sum(values))

asyncio.run(main())
""",
        [],
        "RESULT 496",
        # Legacy profile events count coroutine segments, not logical tasks.
        {"ar_wait": 2, "ar_finally": 1, "ar_worker": 32},
    ),
    "deep_recursion": (
        """def ar_recursive(n):
    if n == 1:
        return 1
    return 1 + ar_recursive(n - 1)

print("RESULT", ar_recursive(96))
""",
        [],
        "RESULT 96",
        {"ar_recursive": 96},
    ),
    "hot_calls": (
        """def ar_hot(n):
    return n + 1

total = 0
for i in range(300000):
    total += ar_hot(i)
print("RESULT", total)
""",
        ["-F", "ar_hot"],
        "RESULT 45000150000",
        {"ar_hot": 300000},
    ),
}


def run(command, cwd, env, timeout):
    with subprocess.Popen(command, cwd=cwd, env=env, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, text=True,
                          errors="replace", start_new_session=True) as proc:
        try:
            output, _ = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL)
            output, _ = proc.communicate()
            raise AssertionError(f"timeout: {command}\n{output}")
        return proc.returncode, output


def counts(report):
    result = {}
    pattern = re.compile(r"^\s*[\d.]+\s+\S+\s+[\d.]+\s+\S+\s+(\d+)\s+(\S+)\s*$")
    for line in report.splitlines():
        match = pattern.match(line)
        if match:
            name = match[2].rsplit(".", 1)[-1]
            result[name] = result.get(name, 0) + int(match[1])
    return result


def evaluate(binary, case, cwd, env, timeout):
    source, options, expected_output, expected_counts = CASES[case]
    workload = cwd / "workload.py"
    workload.write_text(source)
    rc, plain = run([sys.executable, str(workload)], cwd, env, timeout)
    (cwd / "plain.log").write_text(plain)
    if rc or plain.strip() != expected_output:
        raise RuntimeError(f"invalid plain oracle: rc={rc}\n{plain}")
    command = [binary, "record", "--no-pager", "-l", "-d", "trace",
               *options, sys.executable, str(workload)]
    start = time.monotonic()
    rc, output = run(command, cwd, env, timeout)
    elapsed = time.monotonic() - start
    (cwd / "record.log").write_text(output)
    failures = []
    if rc or output.strip() != expected_output:
        last_line = output.strip().splitlines()[-1:] or [""]
        failures.append(f"runtime rc={rc}, last line={last_line[0]!r}")
    if re.search(r"unpaired cygprof|lost (?:records|events)|segmentation fault|"
                 r"failed to (?:create|set) Python event stack", output, re.I):
        failures.append("record warning")
    observed = {}
    rr = rp = None
    if (cwd / "trace").is_dir():
        rr, report = run([binary, "report", "--no-pager", "-d", "trace"],
                         cwd, env, timeout)
        rp, replay = run([binary, "replay", "--no-pager", "-d", "trace"],
                         cwd, env, timeout)
        (cwd / "report.log").write_text(report)
        (cwd / "replay.log").write_text(replay)
        if rr or rp or re.search(r"\bLOST\b|unpaired cygprof", replay):
            failures.append(f"decode report={rr}, replay={rp}")
        observed = counts(report)
        parents = {"mixed_filters": ("ar_allowed", "ar_leaf"),
                   "renamed_module": ("ar_outer", "ar_inside")}
        if case in parents:
            parent, child = parents[case]
            start = replay.find(f"{parent}() {{")
            body = replay.find(f"{child}();")
            end = replay.find(f"}} /* {parent} */")
            if not 0 <= start < body < end:
                failures.append(f"{child} is not nested under {parent}")
        for name, expected in expected_counts.items():
            actual = observed.get(name, 0)
            if actual != expected:
                failures.append(f"{name}: {actual} (expected {expected})")
    else:
        failures.append("no trace directory")
    metrics = {
        "failures": failures,
        "record_seconds": elapsed,
        "record_rc": rc,
        "report_rc": rr,
        "replay_rc": rp,
        "expected_counts": expected_counts,
        "observed_counts": {name: observed.get(name, 0)
                            for name in expected_counts},
    }
    (cwd / "metrics.json").write_text(json.dumps(metrics, indent=2) + "\n")
    return failures, elapsed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--uftrace", type=Path)
    group.add_argument("--after", type=Path)
    parser.add_argument("--before", type=Path)
    parser.add_argument("--case", choices=CASES, action="append")
    parser.add_argument("--timeout", type=float, default=30)
    parser.add_argument("--repeat", type=int, default=1)
    parser.add_argument("--out", type=Path,
                        help="new directory for logs, metrics and raw traces")
    args = parser.parse_args()
    if bool(args.before) != bool(args.after):
        parser.error("--before and --after must be supplied together")
    if args.timeout <= 0 or args.repeat <= 0:
        parser.error("--timeout and --repeat must be positive")
    builds = ([("before", args.before), ("after", args.after)]
              if args.after else [("test", args.uftrace)])
    env = {k: v for k, v in os.environ.items()
           if not k.startswith("UFTRACE_") and k != "PYTHONPATH"}
    env.update(LC_ALL="C", PYTHONHASHSEED="0", PYTHONNOUSERSITE="1")
    failed = False
    cases = args.case or [name for name in CASES if name != "hot_calls"]
    if args.out:
        args.out = args.out.resolve()
        args.out.mkdir(parents=True, exist_ok=False)
    workspace = (nullcontext(args.out) if args.out else
                 tempfile.TemporaryDirectory(prefix="uftrace-production-"))
    with workspace as tmp:
        for label, path in builds:
            binary = str(path.resolve(strict=True))
            passed = 0
            for case in cases:
                timings = []
                for repeat in range(args.repeat):
                    cwd = Path(tmp) / label / case / str(repeat)
                    cwd.mkdir(parents=True)
                    try:
                        failures, elapsed = evaluate(binary, case, cwd, env,
                                                     args.timeout)
                        timings.append(elapsed)
                    except AssertionError as error:
                        failures = [str(error)]
                    suffix = f" [{repeat + 1}]" if args.repeat > 1 else ""
                    status = "FAIL" if failures else "PASS"
                    print(f"{label:6} {status} {case}{suffix}")
                    for failure in failures:
                        print(f"       {failure}")
                    passed += not failures
                if case == "hot_calls" and timings:
                    median = statistics.median(timings)
                    print(f"       median record time: {median:.3f}s")
            total = len(cases) * args.repeat
            print(f"{label:6} {passed}/{total} passed", flush=True)
            if label != "before":
                failed |= passed != total
    if args.out:
        print(f"Logs and traces: {args.out}")
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
