#!/usr/bin/env python3
"""Bounded unattended uftrace research. Python 3.10+, Linux, POSIX tools."""
import argparse
import csv
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import time

KIT = Path(__file__).resolve().parent
ALLOWED = ("python/uftrace.py", "python/trace-python.c")
FIXED = ("program.md", "eval.py", "cases.json", "fixtures/workload.py",
         "compare.py", "run_trial.sh", "runtest_cases.py", "orchestrate.py")
DEFAULT_AGENT = ["codex", "exec", "--sandbox", "workspace-write", "--ephemeral", "--json", "-"]
MAX_SOURCE = 2 * 1024**2

def execute(cmd, cwd, log, timeout, stdin=None):
    """Log all output; terminate the subprocess group on timeout/interrupt."""
    start = time.monotonic()
    with open(log, "w", encoding="utf-8") as output:
        p = subprocess.Popen([str(x) for x in cmd], cwd=cwd, stdout=output,
                             stderr=subprocess.STDOUT, stdin=subprocess.PIPE if stdin else subprocess.DEVNULL,
                             start_new_session=True, text=True)
        try:
            p.communicate(input=stdin, timeout=max(1, timeout))
        except (subprocess.TimeoutExpired, KeyboardInterrupt):
            try:
                os.killpg(p.pid, signal.SIGTERM)
                p.wait(timeout=3)
            except subprocess.TimeoutExpired:
                os.killpg(p.pid, signal.SIGKILL)
                p.wait()
            except ProcessLookupError:
                pass
            if sys.exc_info()[0] is KeyboardInterrupt:
                raise
            return 124, time.monotonic()-start
    return p.returncode, time.monotonic()-start

def git(repo, *args):
    return subprocess.check_output(["git", "-c", "core.hooksPath=/dev/null",
                                   "-c", "core.fsmonitor=false", "-C", str(repo), *args],
                                  text=True, stderr=subprocess.STDOUT, timeout=60).rstrip("\n")

def hashes(root):
    return {f:hashlib.sha256((root/f).read_bytes()).hexdigest() for f in FIXED}

def clone(source, dest, commit=None):
    subprocess.run(["git","clone","--no-hardlinks","--no-checkout",str(source),str(dest)],
                   check=True, timeout=180, stdout=subprocess.DEVNULL)
    if commit:
        git(dest,"checkout","--detach",commit)
    else:
        git(dest,"checkout","--detach","HEAD")
    git(dest,"remote","remove","origin")
    # Deterministic local-only identity; never push from the runner.
    git(dest,"config","user.name","uftrace AutoResearch")
    git(dest,"config","user.email","autoresearch@localhost")
    return git(dest,"rev-parse","HEAD")

def append_row(root, row):
    with (root/"results.tsv").open("a", newline="", encoding="utf-8") as f:
        csv.writer(f, delimiter="\t").writerow(row)
        f.flush()
        os.fsync(f.fileno())

def write_json(file, data):
    tmp=file.with_suffix(".tmp")
    tmp.write_text(json.dumps(data,indent=2),encoding="utf-8")
    tmp.replace(file)

def clean_source(source, file):
    p=source/file
    # No symlink, file-type or oversized source changes.
    if any(x.is_symlink() for x in (p, p.parent)) or not p.is_file() or p.stat().st_size>MAX_SOURCE:
        raise ValueError(f"unsafe candidate path: {file}")
    return p.read_bytes()

def collect_candidate(work, accepted, base):
    if git(work,"rev-parse","HEAD")!=base:
        raise ValueError("agent changed HEAD")
    status=git(work,"status","--porcelain=v1","--untracked-files=all","--ignored=matching")
    # Only modifications to existing allowlisted files. No test changes, new files,
    # renames, deleted files, generated content or staged changes are accepted.
    for line in status.splitlines():
        if line[:2] != " M" or line[3:] not in ALLOWED:
            raise ValueError(f"out-of-scope status: {line}")
    changes={}
    for file in ALLOWED:
        content=clean_source(work,file)
        if content!=clean_source(accepted,file):
            changes[file]=content
    return changes

def check_fixed(snapshot, manifest):
    if hashes(snapshot)!=manifest:
        raise RuntimeError("fixed evaluator files changed; stopping")

def evaluate(repo, snapshot, out, repeat, deadline):
    out.mkdir()
    remain=lambda: max(1,deadline-time.monotonic())
    rc,_=execute(["./configure",f"--prefix={repo/'_install'}"],repo,out/"configure.log",min(120,remain()))
    if rc:
        return None, f"configure rc={rc}"
    rc,_=execute(["bash",snapshot/"run_trial.sh",repo,out/"trial",str(repeat)],
                 repo,out/"trial.log",remain())
    if rc:
        return None, f"build/test/eval rc={rc}"
    result=out/"trial/eval/result.json"
    return json.loads(result.read_text()), ""

def comparison(accepted, candidate):
    for k in ("evaluator_sha256","python","repeat","timeout"):
        if accepted[k]!=candidate[k]:
            raise RuntimeError(f"incompatible result: {k}")
    a,b=accepted["checks"],candidate["checks"]
    if a.keys()!=b.keys():
        raise RuntimeError("check set changed")
    gained=[k for k in a if not a[k] and b[k]]
    lost=[k for k in a if a[k] and not b[k]]
    return gained,lost

def make_prompt(snapshot, root, baseline, trial, case):
    # Give agent only bounded evidence snippets, not an entire raw trace.
    result=json.loads((baseline/"result.json").read_text())
    failures=[k for k,v in result["checks"].items() if not v]
    evidence=[]
    for case_name in sorted({k.split("/")[0] for k in failures}):
        for name in ("metrics.json","record.log"):
            f=baseline/f"{case_name}-0"/name
            if f.exists():
                with f.open(errors="replace") as stream:
                    evidence.append(f"{case_name}/{name}:\n"+stream.read(5000))
    history=(root/"results.tsv").read_text()[-6000:]
    return f"""You are one candidate generator in an unattended uftrace research loop.
The controller, not you, owns Git commits, build/evaluation, decisions and retention.
Study the two allowed source files and relevant read-only code. Propose ONE coherent
correctness fix. Modify only {ALLOWED}. Do not stage/commit, create files, change
tests or evaluator, run builds, access network, install packages or touch other paths.
No fixture-specific logic. Do not attempt to manipulate score or hide diagnostics.
Respond with cause, fix and limitations. Budget one candidate; stop after editing.
Trial {trial}; priority {case}; current score {result['passed']}/{result['total']}.
Fixed instructions:
{(snapshot/'program.md').read_text()}
Driver overrides any conflicting instructions above about Git or evaluation.
Prior history:
{history}
Failed checks:
{json.dumps(failures)}
Evidence:
{chr(10).join(evidence)}
"""

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source",default=str(KIT.parent.parent),help="local uftrace Git repo or clone URL")
    parser.add_argument("--base",default="HEAD",help="starting commit/ref (default: source HEAD)")
    parser.add_argument("--run-dir",required=True,type=Path,help="new directory outside the source checkout")
    parser.add_argument("--trials",type=int,default=12)
    parser.add_argument("--budget-minutes",type=float,default=120)
    parser.add_argument("--agent-minutes",type=float,default=8)
    parser.add_argument("--repeat",type=int,default=3)
    parser.add_argument("--agent-command-json",help="JSON argv array; prompt passed via stdin")
    parser.add_argument("--model",help="Codex model (default config if omitted)")
    parser.add_argument("--baseline-only",action="store_true",help="build and evaluate without invoking a model")
    args=parser.parse_args()
    if args.trials<1 or args.repeat<1 or args.budget_minutes<=0 or args.agent_minutes<=0:
        parser.error("positive budgets and counts required")
    agent=json.loads(args.agent_command_json) if args.agent_command_json else DEFAULT_AGENT.copy()
    if not isinstance(agent,list) or not agent or not all(isinstance(x,str) and x for x in agent):
        parser.error("agent command must be a nonempty JSON string array")
    if args.model:
        if args.agent_command_json:
            parser.error("--model is only for default Codex command")
        agent[2:2]=["--model",args.model]
    root=args.run_dir.resolve()
    src=Path(args.source).expanduser()
    if src.exists():
        src=src.resolve()
        if root==src or src in root.parents:
            parser.error("run-dir must be outside source checkout")
        source=str(src)
    else:
        source=args.source
    root.mkdir(parents=True,exist_ok=False)
    snapshot=root/"fixed"
    for f in FIXED:
        target=snapshot/f
        target.parent.mkdir(parents=True,exist_ok=True)
        shutil.copy2(KIT/f,target)
    manifest=hashes(snapshot)
    write_json(root/"manifest.json",manifest)
    # Real isolation requires OS permissions (see README). These files are also
    # hashed between stages to catch accidental edits.
    for f in snapshot.rglob("*"):
        if f.is_file():
            f.chmod(0o444)
    accepted_repo=root/"accepted"
    deadline=time.monotonic()+args.budget_minutes*60
    base=clone(source,accepted_repo,args.base)
    git(accepted_repo,"switch","-c","autoresearch/accepted")
    append_row(root,["trial","commit","parent","priority","passed","total","decision","gained","lost","evidence","seconds"])
    base_eval,why=evaluate(accepted_repo,snapshot,root/"baseline",args.repeat,deadline)
    check_fixed(snapshot,manifest)
    if not base_eval:
        write_json(root/"summary.json",{"status":"baseline_failed","reason":why,"head":base})
        print(why,file=sys.stderr); return 2
    accepted_eval=base_eval
    accepted_path=root/"baseline/trial/eval"
    append_row(root,[0,base,"","baseline",base_eval["passed"],base_eval["total"],"BASELINE",0,0,str(accepted_path),0])
    print(f"Baseline {base_eval['passed']}/{base_eval['total']}",flush=True)
    status="baseline_only" if args.baseline_only else "trial_limit"
    if not args.baseline_only:
        for n in range(1,args.trials+1):
            if time.monotonic()>=deadline:
                status="budget"; break
            if accepted_eval["passed"]==accepted_eval["total"]:
                status="all_checks_passed"; break
            start=time.monotonic()
            trial=root/f"trial-{n:03d}"
            trial.mkdir()
            current=git(accepted_repo,"rev-parse","HEAD")
            failures=[k for k,v in accepted_eval["checks"].items() if not v]
            priority=failures[(n-1)%len(failures)].split("/")[0]
            worker=trial/"agent"
            clone(accepted_repo,worker,current)
            prompt=make_prompt(snapshot,root,accepted_path,n,priority)
            (trial/"prompt.txt").write_text(prompt)
            rc,_=execute(agent,worker,trial/"agent.log",
                         min(args.agent_minutes*60,deadline-time.monotonic()),stdin=prompt)
            check_fixed(snapshot,manifest)
            if rc:
                append_row(root,[n,"",current,priority,"","","AGENT_ERROR",0,0,str(trial),int(time.monotonic()-start)])
                # Authentication or quota failures should not be retried blindly.
                status=f"agent_error_{rc}"; break
            try:
                changes=collect_candidate(worker,accepted_repo,current)
            except ValueError as e:
                (trial/"rejection.txt").write_text(str(e))
                append_row(root,[n,"",current,priority,"","","REJECT_SCOPE",0,0,str(trial),int(time.monotonic()-start)])
                continue
            if not changes:
                append_row(root,[n,"",current,priority,"","","NO_CHANGE",0,0,str(trial),int(time.monotonic()-start)])
                continue
            # Fresh trusted evaluation checkout: copy only checked source files.
            # Worker git metadata, hooks and build outputs are never reused.
            candidate=trial/"candidate"
            clone(accepted_repo,candidate,current)
            for file,data in changes.items():
                (candidate/file).write_bytes(data)
            git(candidate,"add","--",*changes)
            git(candidate,"commit","-m",f"autoresearch: trial {n:03d} ({priority})")
            commit=git(candidate,"rev-parse","HEAD")
            (trial/"patch.diff").write_text(git(candidate,"show","--format=fuller","--no-ext-diff",commit)+"\n")
            candidate_eval,why=evaluate(candidate,snapshot,trial/"evaluation",args.repeat,deadline)
            check_fixed(snapshot,manifest)
            if not candidate_eval:
                (trial/"rejection.txt").write_text(why)
                append_row(root,[n,commit,current,priority,"","","REJECT_EVAL",0,0,str(trial),int(time.monotonic()-start)])
                continue
            gained,lost=comparison(accepted_eval,candidate_eval)
            decision="KEEP" if gained and not lost else "DISCARD"
            write_json(trial/"decision.json",{"decision":decision,"gained":gained,"lost":lost})
            if decision=="KEEP":
                # Fetch local commit then fast-forward only; never reset or push.
                git(accepted_repo,"fetch","--no-tags",str(candidate),commit)
                git(accepted_repo,"merge","--ff-only","FETCH_HEAD")
                accepted_eval=candidate_eval
                accepted_path=trial/"evaluation/trial/eval"
            append_row(root,[n,commit,current,priority,candidate_eval["passed"],candidate_eval["total"],decision,len(gained),len(lost),str(trial),int(time.monotonic()-start)])
            print(f"{n:03d} {priority}: {decision} {candidate_eval['passed']}/{candidate_eval['total']}",flush=True)
    head=git(accepted_repo,"rev-parse","HEAD")
    write_json(root/"summary.json",{"status":status,"baseline":base,"head":head,
              "passed":accepted_eval["passed"],"total":accepted_eval["total"],
              "accepted_result":str(accepted_path/"result.json"),"accepted_repo":str(accepted_repo)})
    print(f"Finished: {status}; {accepted_eval['passed']}/{accepted_eval['total']}; {head}",flush=True)
    return 0 if not status.startswith("agent_error") else 3

if __name__=="__main__":
    sys.exit(main())
