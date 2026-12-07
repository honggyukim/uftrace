# uftrace Python tracing AutoResearch starter kit

## 목표
Coding Agent가 uftrace의 Python 추적 구현을 수정하면서, 독립적인 평가기로
프로그램 동작과 추적 정확성 개선 여부를 반복 검증하기 위한 초기 실행 패키지.
Karpathy의 [autoresearch](https://github.com/karpathy/autoresearch) 방식(고정 평가,
수정→실험→채택/폐기)을 시스템 SW 안정성 연구에 맞게 변형했다.

## 바로 실행
Linux x86-64, Git, C/C++ toolchain, GNU make, pkg-config, Python 3 개발 헤더 및
해당 인터프리터를 준비한다. Ubuntu 환경의 예: build-essential, pkg-config,
python3-dev; 선택적 libelf-dev, libdw-dev 등. 버전에 맞는 개발 패키지는 관리자가
별도로 설치한다. 일반 사용자로 실행하며 GPU는 필요 없다. 성능 비교는 같은 CPU,
Python, 부하, 빌드 옵션에서 수행한다.

```bash
unzip uftrace-python-autoresearch.zip
cd uftrace-autoresearch
# 신규/전용 checkout. upstream baseline은 아래 SHA로 고정되어 있다.
bash setup.sh ../uftrace-research
# 초기 기준선 (기본 3회 반복)
bash run_trial.sh ../uftrace-research ../runs/baseline 3
```

사용자에게 제공된 실제 평가 도구는 Python 표준 라이브러리만 필요하다.
uftrace가 Python 지원으로 빌드되었는지 `uftrace --version`의 python3와
설치된 uftrace_python.so로 확인해야 한다. 현 upstream configure는 non-TTY 출력에서
libpython이 OFF로 잘못 표시될 수 있으므로 출력 한 줄만으로 판단하지 않는다.
커스텀 Python을 쓰면 해당 pkg-config 경로와 LD_LIBRARY_PATH를 유지한다.
기존 checkout의 tracked files가 변경되어 있으면 시험을 막는다.

## Agent 실행 (12회 / 2시간 기본 예산)
Coding Agent에게 작업 디렉터리인 ../uftrace-research를 선택하게 하고,
이 패키지의 program.md를 읽힌다. 예시:
```bash
KIT="$(pwd)"
cd ../uftrace-research
codex
# Agent에 전달: Read ../uftrace-autoresearch/program.md and follow it.
# Use ../runs/baseline as accepted evaluation; start with threads.
```
Claude Code도 동일한 program.md를 사용할 수 있다. 비대화형 실행은 에이전트의
권한/비용 한도와 외부 드라이버의 시간 제한을 관리자가 먼저 정한다.
수동 Agent 실행 외에도 orchestrate.py를 통해 모델 호출과 Git 채택/폐기를
자동화할 수 있다(아래 완전 무인 실행 참조). 연구용 소스에만 쓰기 권한을
주고, evaluator는 별도 읽기 전용 위치에 보관하는 것이 바람직하다.

## 고정 평가 계약
- `eval.py`: 동일 workload를 일반 Python과 uftrace record로 각각 실행.
  결과 marker와 종료 코드, report/replay 성공, 일부 데이터 손실 및 오류 경고,
  지정 함수별 정확한 호출 횟수 검증.
- `cases.json`: 10개 표준 라이브러리 기반 workload 및 기대 결과.
- `compare.py`: 동일 평가/설정만 비교. 하나 이상 새로 통과, 기존 통과 항목
  손실 없음일 때 KEEP. 느린 시험도 실패로 처리하며, 개선 없는 결과는 보류/폐기.
- `run_trial.sh`: local make/install, 기존 upstream Python 테스트, pilot 평가.
- `fixtures/workload.py`: test-only workload. Agent 수정 금지.
- `baseline/`: 이 답변 작성 과정에서 확보한 실제 baseline 기록(환경은 아래 참고).

각 trial마다 결과 JSON, raw stdout/stderr, trace, report, replay가 따로 저장된다.
기본 3회 반복, 한 명령당 timeout 35초(빌드는 별도), 약 수백 MB의 디스크가
필요할 수 있다. 장기 실험에서는 보관 정책과 디스크 한도를 별도로 설정한다.
`compare.py` 예시:
```bash
python3 compare.py ../runs/baseline/eval/result.json ../runs/trial-001/eval/result.json
```

## 평가 한계
초기 suite의 'native'는 Python builtin/C-call 및 예외 경로 smoke test이며
C/C++ 내부 함수 전체 추적을 보증하지 않는다. async는 일반 호출 횟수만
검증하며 coroutine active/wait latency 및 Task identity는 평가하지 못한다.
report 함수명 suffix 집계 방식은 동일한 이름의 서로 다른 코드 객체를
정확히 구분하지 못하므로 symbol identity 전용 검증은 Phase 2다.
report/replay 성공은 완전한 트리 검증이 아니다. ASan 및 실제 프로젝트 검증,
upstream C/C++ 전체 테스트는 별도 단계. 모든 check 통과는 pilot 완료일 뿐이다.

## 확장 계획
1. Phase 1: 현재 실패한 Thread, spawn, thread filter 해결. 원래 12개 Python
   test와 새로운 37개 check × 3 반복 모두 통과.
2. Phase 2: CPython 버전별 matrix, ASan/UBSan, fault injection, exact call graph
   및 task-aware oracle, 동명이인 symbol, native extension 검증.
3. Phase 3: FastAPI/MemMachine, NumPy/PyTorch, vLLM으로 확장.
   30분~24시간 stress, workload parity, trace loss/size/overhead 기록.
4. Phase 4: sys.monitoring backend와 legacy 비교, on-demand tracing,
   compact report, Agent skill, 실제 AutoResearch 병목 분석 실험.

Sources: [uftrace](https://github.com/namhyung/uftrace),
[Python tracing implementation](https://github.com/namhyung/uftrace/blob/master/python/trace-python.c),
[PEP 669](https://peps.python.org/pep-0669/).

## 완전 무인 실행 (orchestrate.py)
이 스크립트는 모델 호출→후보 파일 검사→독립 checkout에서의 commit→build/install→
기존 테스트 및 고정 평가→keep/discard→accepted ref fast-forward까지 자동화한다.
기본 모델 CLI는 인증이 완료되어 있는 Codex CLI다. 모델 호출 비용과 시간 제한은
사용자가 운영 환경에서 관리한다. GitHub 자격증명은 필요하지 않으며 runner에서
push나 PR 생성은 하지 않는다.

저장소의 `tools/autoresearch/` 위치에서 실행할 경우:
```bash
# 연구용 실행 디렉터리는 source checkout 외부에 새로 만든다.
python3 tools/autoresearch/orchestrate.py \
  --source "$PWD" --run-dir ../uftrace-run-001 \
  --trials 12 --budget-minutes 120 --agent-minutes 8 --repeat 3
```

Codex 모델을 명시하려면 `--model MODEL`을 추가한다. 다른 CLI는 stdin prompt를
읽고 종료하며 현재 작업 디렉터리의 허용된 소스 두 개만 편집하는 어댑터를
JSON 배열로 지정한다. 예: `--agent-command-json '["/path/to/agent-wrapper"]'`.
셸 문자열을 실행하지 않는다. 인증/환경만 확인하려면 `--baseline-only`.
기존 accepted repository를 바탕으로 새 연구를 시작하려면 `--source`에
이전 실행의 `accepted/`를 주고 새 `--run-dir`를 지정한다.

### 실행 구조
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

- Worker commits/renames/new files/out-of-scope edits are rejected. Only two existing
  Python source files are copied into a fresh evaluator clone. No worker Git metadata,
  executable/configuration or generated artifacts are used by the evaluator.
- Accepted ref advances using only fast-forward; rejected candidate commits and logs
  remain in their own checkout. No reset of source work or force push.
- Fixed program/evaluation files are hashed before/after each stage. Every test
  requires the pinned 12 upstream Python tests to pass; score and individual check
  regressions determine acceptance, not the agent's claimed result.
- Model CLI nonzero return stops the run (avoids looping on expired auth/quota).
  Individual build/test commands and model invocation are time bounded. An overall
  budget is enforced for starting trials and evaluation; use cgroup/VM-level process
  limits for a hard deadline and cleanup of descendants that create new sessions.
- The runner expects a trusted model implementation, not adversarial native code.
  File permissions/hashes are not a complete security boundary. Use separate OS
  identities or per-stage containers, read-only evaluation mount, no secrets in the
  worker, no arbitrary MCP connections, no network apart from the model connection,
  disk/memory/CPU quotas. Candidate C code runs during evaluation and is untrusted.
  Do not use the orchestrator on production or proprietary systems.
- A KEEP is a pilot result, not a release decision. Human source review,
  sanitizer and native regression suite are needed before upstream submission.

For a reproducible baseline, use commit
`676655da61714dffe95462640130c0a4fff264f1` or the kit-containing branch derived from
it. Actual initial evaluation and limitations are in `baseline/SUMMARY.md`.
