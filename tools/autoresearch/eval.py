#!/usr/bin/env python3
"""Fixed evaluator. Build separately; invokes the exact supplied uftrace binary.
Run in an isolated test environment. No credentials or external services required."""
import argparse
import hashlib
import json
import os
import pathlib
import re
import shutil
import signal
import subprocess
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parent

def run(cmd, cwd, log, timeout, env):
    start = time.monotonic()
    with open(log, "w", encoding="utf-8") as f:
        p = subprocess.Popen([str(c) for c in cmd], cwd=cwd, env=env,
                             stdout=f, stderr=subprocess.STDOUT, start_new_session=True)
        try:
            rc = p.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            os.killpg(p.pid, signal.SIGKILL)
            p.wait()
            rc = 124
    return rc, time.monotonic() - start

def parse_report(text):
    # Default uftrace report: total [unit], self [unit], calls, function.
    out = {}
    num = r"[0-9]+(?:\.[0-9]+)?"
    unit = r"\S+"
    pattern = re.compile(r"^\s*"+num+r"\s+"+unit+r"\s+"+num+r"\s+"+unit+
                         r"\s+(\d+)\s+(\S.*?)\s*$")
    for line in text.splitlines():
        m = pattern.match(line)
        if m:
            name = m.group(2).strip("`")
            key = name.rsplit(".", 1)[-1]
            if key.startswith("ar_"):
                out[key] = out.get(key, 0) + int(m.group(1))
    return out

def marker_ok(text, expected):
    return re.findall(r"^AR_RESULT=(-?\d+)\s*$", text, re.M) == [str(expected)]

def digest():
    h = hashlib.sha256()
    for f in ("eval.py", "cases.json", "fixtures/workload.py"):
        h.update(f.encode()); h.update((ROOT/f).read_bytes())
    return h.hexdigest()

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--uftrace", required=True, type=pathlib.Path)
    p.add_argument("--python", default=sys.executable)
    p.add_argument("--out", required=True, type=pathlib.Path)
    p.add_argument("--timeout", type=float, default=35)
    p.add_argument("--repo", type=pathlib.Path)
    p.add_argument("--repeat", type=int, default=3)
    args = p.parse_args()
    if args.repeat < 1 or args.timeout <= 0:
        p.error("positive repeat and timeout required")
    binary = args.uftrace.resolve(strict=True)
    interpreter = pathlib.Path(shutil.which(args.python) or args.python).resolve(strict=True)
    if not os.access(binary, os.X_OK):
        p.error("uftrace binary not executable")
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    env = {k:v for k,v in os.environ.items() if not k.startswith("UFTRACE_")}
    env.update(LC_ALL="C", PYTHONHASHSEED="0", PYTHONNOUSERSITE="1",
               PATH=str(interpreter.parent)+os.pathsep+env.get("PATH",""))
    env.pop("PYTHONPATH", None)
    version = subprocess.run([str(binary), "--version"], env=env, capture_output=True, text=True, timeout=10)
    if version.returncode or not re.search(r"\bpython[23]?\b", version.stdout, re.I):
        raise SystemExit("Invalid environment: uftrace built without Python support: "+version.stdout)
    pyver = subprocess.check_output([str(interpreter), "--version"], text=True).strip()
    cases = json.loads((ROOT/"cases.json").read_text())
    results = {}
    for case in cases:
        cid = case["id"]
        for i in range(args.repeat):
            work = out / f"{cid}-{i}"
            work.mkdir()
            script = work/"workload.py"
            script.write_text("#!"+str(interpreter)+"\n"+(ROOT/"fixtures/workload.py").read_text().split("\n",1)[1])
            script.chmod(0o755)
            rc0, t0 = run([interpreter, script, cid], work, work/"plain.log", args.timeout, env)
            if rc0 or not marker_ok((work/"plain.log").read_text(errors="replace"), case["result"]):
                raise SystemExit(f"Invalid oracle/environment: {work}/plain.log")
            trace = work/"trace"
            rc, t = run([binary,"record","--no-pager","--nest-libcall","-d",trace,
                         *case.get("options",[]),script,cid], work,work/"record.log",args.timeout,env)
            record = (work/"record.log").read_text(errors="replace")
            ok_runtime = rc == 0 and marker_ok(record,case["result"])
            warning = bool(re.search(r"unpaired cygprof|segmentation fault|\bASan\b|AddressSanitizer|UndefinedBehaviorSanitizer|\bLOST\b.*(?:record|event)|lost (?:records|events)",record,re.I))
            rr = rp = -1
            counts = {}
            replay_text = ""
            if trace.is_dir():
                rr,_ = run([binary,"report","--no-pager","-d",trace],work,work/"report.log",args.timeout,env)
                rp,_ = run([binary,"replay","--no-pager","-d",trace],work,work/"replay.log",args.timeout,env)
                counts = parse_report((work/"report.log").read_text(errors="replace"))
                replay_text = (work/"replay.log").read_text(errors="replace")
            warning |= bool(re.search(r"LOST\s+\d+|lost (?:records|events)|segmentation fault",replay_text,re.I))
            checks = {f"{cid}/{i}/runtime":ok_runtime,
                      f"{cid}/{i}/decode":rr==0 and rp==0 and not warning}
            checks.update({f"{cid}/{i}/count/{k}":rr==0 and counts.get(k,0)==v
                           for k,v in case["counts"].items()})
            # Keep individual checks for diagnostics, but counts only pass on valid execution.
            for k,v in list(checks.items()):
                if "/count/" in k:
                    checks[k] = v and ok_runtime and rr==0 and rp==0 and not warning
            results.update(checks)
            meta = {"rc":rc,"report_rc":rr,"replay_rc":rp,"counts":counts,
                    "plain_seconds":t0,"record_seconds":t,"trace_bytes":sum(f.stat().st_size for f in trace.rglob("*") if f.is_file()) if trace.exists() else 0,
                    "checks":checks}
            (work/"metrics.json").write_text(json.dumps(meta,indent=2))
            print(cid,i,sum(checks.values()),"/",len(checks),flush=True)
    commit = None
    if args.repo:
        commit = subprocess.check_output(["git","-C",str(args.repo),"rev-parse","HEAD"], text=True).strip()
    report = {"evaluator_sha256":digest(),"commit":commit,"binary":str(binary),
              "binary_sha256":hashlib.sha256(binary.read_bytes()).hexdigest(),
              "uftrace_version":version.stdout.strip(),"python":pyver,
              "repeat":args.repeat,"timeout":args.timeout,"checks":results,
              "passed":sum(results.values()),"total":len(results)}
    (out/"result.json").write_text(json.dumps(report,indent=2))
    print(f"SCORE={report['passed']}/{report['total']} (diagnostic, not certification)")
    return 0
if __name__ == "__main__":
    sys.exit(main())
