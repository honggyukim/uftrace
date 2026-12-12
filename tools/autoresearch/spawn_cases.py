#!/usr/bin/env python3
"""Compare Python spawn tracing, shared table growth and crash recovery."""

import argparse
from contextlib import nullcontext
import os
from pathlib import Path
import re
import sys
import tempfile

from production_cases import counts, run


WORKERS = """import multiprocessing as mp
import os


def ar_leaf():
    return 1


def ar_grandchild():
    assert sum(ar_leaf() for _ in range(5)) == 5


def ar_child():
    child = mp.get_context("spawn").Process(target=ar_grandchild)
    child.start()
    child.join(10)
    assert child.exitcode == 0


if __name__ == "__main__":
    # A new interpreter must locate the bootstrap independently of cwd
    # and the application's changes to PYTHONPATH.
    os.environ.pop("PYTHONPATH", None)
    os.chdir("other")
    children = [mp.get_context("spawn").Process(target=ar_child)
                for _ in range(2)]
    for child in children:
        child.start()
    for child in children:
        child.join(10)
        assert child.exitcode == 0
    print("RESULT OK", flush=True)
"""

GROWTH = """import multiprocessing as mp


def ar_grow(worker):
    for i in range(2500):
        name = "ar_dynamic_%d_%d_" % (worker, i) + "x" * 180
        exec("def " + name + "(): return 1\\n" + name + "()")


if __name__ == "__main__":
    children = [mp.get_context("spawn").Process(target=ar_grow, args=(i,))
                for i in range(3)]
    for child in children:
        child.start()
    for child in children:
        child.join(20)
        assert child.exitcode == 0
    print("RESULT OK", flush=True)
"""

CRASH = """import multiprocessing as mp
import os
import signal


def ar_child_work():
    return 1


def worker(crash):
    for _ in range(5):
        ar_child_work()
    if crash:
        os.kill(os.getpid(), signal.SIGKILL)
    os._exit(0)


def ar_parent_work():
    return 1


if __name__ == "__main__":
    ctx = mp.get_context("spawn")
    for crash in (False, True):
        child = ctx.Process(target=worker, args=(crash,))
        child.start()
        child.join(10)
        assert child.exitcode == (-9 if crash else 0)
    ar_parent_work()
    print("RESULT OK", flush=True)
    os.kill(os.getpid(), signal.SIGKILL)
"""


def name_counts(report, expected):
    actual = counts(report)
    for name, count in expected.items():
        if actual.get(name, 0) != count:
            raise AssertionError(
                f"{name}: {actual.get(name, 0)} calls (expected {count})")


def tids(replay, name):
    pattern = r"\[\s*(\d+)\].*\b" + re.escape(name) + r"\(\);"
    return set(re.findall(pattern, replay))


def check_growth(cwd, report, replay):
    symbols = {}
    debug = {}
    sym = (cwd / "trace/python.fake.sym").read_bytes()
    dbg = (cwd / "trace/python.fake.dbg").read_bytes()
    if b"\0" in sym or b"\0" in dbg:
        raise AssertionError("NUL bytes in shared table")
    for line in sym.splitlines():
        fields = line.split(maxsplit=2)
        if len(fields) == 3:
            name = fields[2].rsplit(b".", 1)[-1]
            if name.startswith(b"ar_dynamic_"):
                symbols[name] = int(fields[0], 16)
    for line in dbg.splitlines():
        fields = line.split(maxsplit=2)
        if len(fields) == 3 and fields[0] == b"F:":
            name = fields[2].rsplit(b".", 1)[-1]
            if name.startswith(b"ar_dynamic_"):
                debug[name] = int(fields[1], 16)
    expected = {("ar_dynamic_%d_%d_" % (worker, i)).encode() + b"x" * 180
                for worker in range(3) for i in range(2500)}
    if symbols.keys() != expected:
        raise AssertionError(f"{len(symbols)}/{len(expected)} dynamic symbols")
    if len(set(symbols.values())) != len(expected) or debug != symbols:
        raise AssertionError("colliding or mismatched symbol/debug addresses")
    if len(sym) <= 1024 * 1024 or len(dbg) <= 1024 * 1024:
        raise AssertionError("shared tables did not grow beyond initial size")
    name_counts(report, {name.decode(): 1 for name in expected})
    pattern = r"\[\s*(\d+)\].*\bar_dynamic_"
    if len(set(re.findall(pattern, replay))) != 3:
        raise AssertionError("dynamic calls did not appear on three TIDs")


def evaluate(binary, case, cwd, env):
    script = cwd / "workload.py"
    options = []
    expected_rc = 0
    plain_rc = 0
    if case in ("workers", "module"):
        source = WORKERS
        (cwd / "other").mkdir()
        if case == "module":
            pkg = cwd / "package"
            pkg.mkdir()
            (pkg / "__init__.py").touch()
            script = pkg / "workload.py"
            args = ["-m", "package.workload"]
        else:
            args = [str(script)]
    elif case == "growth":
        source = GROWTH
        args = [str(script)]
        options = ["-F", "ar_dynamic_.*"]
    else:
        source = CRASH
        args = [str(script)]
        expected_rc, plain_rc = 2, -9

    script.write_text(source)
    rc, plain = run([sys.executable, *args], cwd, env, 45)
    (cwd / "plain.log").write_text(plain)
    if rc != plain_rc or plain.strip() != "RESULT OK":
        raise RuntimeError(f"invalid plain oracle: rc={rc}, {plain}")

    cmd = [binary, "record", "--no-pager", "-l", "-d", "trace",
           *options, sys.executable, *args]
    rc, record = run(cmd, cwd, env, 45)
    (cwd / "record.log").write_text(record)
    if rc != expected_rc or record.splitlines().count("RESULT OK") != 1:
        raise AssertionError(f"record exit={rc}: {record}")
    if case == "crash" and "child terminated by signal: 9" not in record:
        raise AssertionError("missing root crash diagnostic")
    if re.search(r"unpaired cygprof|\bLOST\b|spawn setup failed|"
                 r"failed to open Python shared table", record, re.I):
        raise AssertionError(f"record warning: {record}")

    rc, report = run([binary, "report", "--no-pager", "-d", "trace"],
                     cwd, env, 45)
    (cwd / "report.log").write_text(report)
    if rc:
        raise AssertionError(f"report exit={rc}")
    rc, replay = run([binary, "replay", "--no-pager", "--srcline",
                      "-d", "trace"], cwd, env, 45)
    (cwd / "replay.log").write_text(replay)
    if rc or re.search(r"\bLOST\b|unpaired cygprof", replay):
        raise AssertionError(f"replay exit={rc}")

    if case in ("workers", "module"):
        name_counts(report, {"ar_child": 2, "ar_grandchild": 2, "ar_leaf": 10})
        if len(tids(replay, "ar_leaf")) != 2:
            raise AssertionError("grandchild calls did not appear on two TIDs")
    elif case == "growth":
        check_growth(cwd, report, replay)
    else:
        name_counts(report, {"ar_child_work": 10, "ar_parent_work": 1})
        if len(tids(replay, "ar_child_work")) != 2:
            raise AssertionError("child calls did not appear on two TIDs")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--uftrace", type=Path)
    group.add_argument("--after", type=Path)
    parser.add_argument("--before", type=Path)
    parser.add_argument("--case", choices=("workers", "module", "growth", "crash"),
                        action="append")
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    if bool(args.before) != bool(args.after):
        parser.error("--before and --after must be supplied together")

    builds = ([("before", args.before), ("after", args.after)]
              if args.after else [("test", args.uftrace)])
    cases = args.case or ["workers", "module", "growth", "crash"]
    env = {k: v for k, v in os.environ.items()
           if not k.startswith("UFTRACE_") and k != "PYTHONPATH"}
    env.update(LC_ALL="C", PYTHONHASHSEED="0", PYTHONNOUSERSITE="1")

    if args.out:
        args.out = args.out.resolve()
        args.out.mkdir(parents=True, exist_ok=False)
    workspace = (nullcontext(args.out) if args.out else
                 tempfile.TemporaryDirectory(prefix="uftrace-spawn-"))
    failed = False
    with workspace as tmp:
        for label, path in builds:
            binary = str(path.resolve(strict=True))
            passed = 0
            for case in cases:
                cwd = Path(tmp) / label / case
                cwd.mkdir(parents=True)
                try:
                    evaluate(binary, case, cwd, env)
                except (AssertionError, FileNotFoundError) as error:
                    print(f"{label:6} FAIL {case}: {error}", flush=True)
                else:
                    print(f"{label:6} PASS {case}", flush=True)
                    passed += 1
            print(f"{label:6} {passed}/{len(cases)} passed", flush=True)
            if label != "before":
                failed |= passed != len(cases)
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
