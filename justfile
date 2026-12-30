# 모든 검사·생성·실행 명령은 여기에만 정의한다. 사람, Claude, lefthook, CI가 같은 레시피를 부른다.
# Windows에서는 Git Bash(sh)가 PATH에 있어야 한다.

control_plane := "services/control-plane"
agent := "services/agent"
console := "apps/console"
# 로컬 kind의 이름. 시험용 클러스터에 같은 레시피를 쓸 때만 바꾼다: just kind_cluster=<이름> local-up
# local-check는 스크립트에 이름이 있어 늘 defenseloop를 본다.
kind_cluster := "defenseloop"
# EKS 회차에서 쓰는 kubectl 컨텍스트. just eks-base가 만든다.
eks_context := "defenseloop-eks"

default:
    @just --list

# 의존성 설치와 git hook 설치
setup:
    npm ci
    cd {{agent}} && uv sync
    npx lefthook install

# 전 언어 포맷 적용
fmt:
    cd {{control_plane}} && ./gradlew spotlessApply -q
    cd {{agent}} && uv run ruff format . && uv run ruff check --fix .
    npx prettier --write . --log-level warn

# 포맷 검사(고치지 않음)
fmt-check:
    cd {{control_plane}} && ./gradlew spotlessCheck -q
    cd {{agent}} && uv run ruff format --check .
    npx prettier --check . --log-level warn

lint:
    cd {{agent}} && uv run ruff check . && uv run mypy
    cd {{console}} && npx eslint . && npx tsc --noEmit

test:
    cd {{control_plane}} && ./gradlew test
    cd {{agent}} && uv run pytest

# 파일 하나만 테스트한다. 예: just test-one services/agent/tests/test_analysis_result_contract.py
test-one path:
    #!/usr/bin/env bash
    set -euo pipefail
    p="{{path}}"
    case "$p" in
      {{agent}}/*) cd {{agent}} && uv run pytest "${p#{{agent}}/}" ;;
      {{control_plane}}/*) cd {{control_plane}} && ./gradlew test --tests "*.$(basename "$p" .java)" ;;
      *) echo "test-one이 지원하지 않는 경로: $p" >&2; exit 1 ;;
    esac

# 모듈 경계 검사(Spring Modulith)
arch:
    cd {{control_plane}} && ./gradlew test --tests '*ModuleStructureTest'

# contracts/에서 Python 모델을, 콘솔 API 문서에서 콘솔 타입을 만든다. Java 타입은 Gradle 빌드가 만든다.
gen: gen-agent gen-console

gen-agent:
    cd {{agent}} && uv run datamodel-codegen --input ../../contracts/analysis-request.schema.json --output src/defenseloop_agent/generated/analysis_request.py
    cd {{agent}} && uv run datamodel-codegen --input ../../contracts/analysis-response.schema.json --output src/defenseloop_agent/generated/analysis_response.py
    cd {{agent}} && uv run datamodel-codegen --input ../../contracts/analysis-failure.schema.json --output src/defenseloop_agent/generated/analysis_failure.py
    cd {{agent}} && uv run datamodel-codegen --input ../../contracts/analysis-result.schema.json --output src/defenseloop_agent/generated/analysis_result.py

# 콘솔 API 문서(apps/console/src/generated/openapi.json)에서 콘솔 타입을 만든다
gen-console:
    cd {{console}} && npx openapi-typescript src/generated/openapi.json -o src/generated/api.ts

# control-plane 코드로 콘솔 API 문서를 다시 쓰고 콘솔 타입을 만든다. Docker가 떠 있어야 한다.
gen-api:
    cd {{control_plane}} && DEFENSELOOP_WRITE_OPENAPI=true ./gradlew test --tests '*.ConsoleApiDocumentTest' --rerun -q
    just gen-console

# 생성물이 원본과 맞는지 검사. 콘솔 API 문서가 코드와 같은지는 control-plane 테스트(ConsoleApiDocumentTest)가 본다.
gen-check: gen-agent-check gen-console-check

gen-agent-check: gen-agent
    just _generated-unchanged {{agent}}/src/defenseloop_agent/generated

gen-console-check: gen-console
    just _generated-unchanged {{console}}/src/generated

[private]
_generated-unchanged dir:
    #!/usr/bin/env bash
    set -euo pipefail
    dir="{{dir}}"
    if ! git diff --quiet -- "$dir" || [ -n "$(git ls-files --others --exclude-standard -- "$dir")" ]; then
      echo "생성 코드가 원본과 다르다. just gen 결과를 커밋한다." >&2
      git status --short -- "$dir" >&2
      exit 1
    fi

# 정상·위험 요청 세트(go-ftw 시험 파일과 manifest)를 만든다
reqset:
    uv run --project {{agent}} python waf/requests/generate.py
    uv run --project {{agent}} python waf/requests/eval_v1.py
    uv run --project {{agent}} python waf/requests/train_v1.py
    uv run --project {{agent}} python waf/requests/types_v1.py
    uv run --project {{agent}} python waf/requests/pairs_v1.py

# 저장소 밖에 받아 둔 외부 요청을 외부와 끊긴 Coraza로 보내고 시험 후보를 고른다. 결과 폴더도 저장소 밖에 둔다
external-send folder out:
    uv run --project {{agent}} python -I experiments/run-external-v1-local/run.py "{{folder}}" "{{out}}"

# external-send의 후보를 읽고 라벨을 확인할 화면(labels.html)을 그 결과 폴더에 만든다
external-labels out:
    uv run --project {{agent}} python -I experiments/run-external-v1-local/labels.py "{{out}}"

# 따로 판정한 답 둘이 갈린 후보와, 둘 다 맞음인 후보의 표본만 담은 화면(review.html)을 첫 답이 있는 폴더에 만든다
external-review out first second *options:
    uv run --project {{agent}} python -I experiments/run-external-v1-local/labels.py "{{out}}" --judged "{{first}}" "{{second}}" {{options}}

# 라벨을 확인하고 고른 후보를 외부 시험 세트로 고정한다(eval/external-v1). 이미 고정했으면 그대로인지만 본다
external-freeze out chosen:
    uv run --project {{agent}} python -I experiments/run-external-v1-local/freeze.py "{{out}}" "{{chosen}}"

# 정상 요청에 걸린 규칙 목록(policies/)을 측정 기록에서 만든다
normal-request-rules:
    uv run --project {{agent}} python waf/requests/normal_request_rules.py

# 요청 세트 생성기 검사와, 커밋된 세트·정상 요청에 걸린 규칙 목록이 만든 결과와 같은지 검사
reqset-check: reqset
    #!/usr/bin/env bash
    set -euo pipefail
    cfg={{agent}}/pyproject.toml
    uv run --project {{agent}} ruff format --check --config "$cfg" waf/requests
    uv run --project {{agent}} ruff check --config "$cfg" waf/requests
    uv run --project {{agent}} mypy --strict waf/requests/generate.py waf/requests/normal_request_rules.py \
      waf/requests/eval_v1.py waf/requests/eval_v1_values.py waf/requests/test_eval_v1.py \
      waf/requests/train_v1.py waf/requests/train_v1_values.py waf/requests/test_train_v1.py \
      waf/requests/types_v1.py waf/requests/types_v1_values.py waf/requests/test_types_v1.py \
      waf/requests/pairs_v1.py waf/requests/pairs_v1_values.py waf/requests/test_pairs_v1.py training/train_lora.py
    uv run --project {{agent}} pytest -q -p no:cacheprovider waf/requests
    uv run --project {{agent}} python waf/requests/normal_request_rules.py --check
    # 새 유형 세트, 빠진 짝 세트, 외부 요청을 보내는 스크립트. 여기서는 보내지 않는다.
    for sender in experiments/run-types-v1-local experiments/run-pairs-v1-local experiments/run-external-v1-local; do
      uv run --project {{agent}} ruff format --check --config "$cfg" "$sender"
      uv run --project {{agent}} ruff check --config "$cfg" "$sender"
      MYPYPATH="$sender" uv run --project {{agent}} mypy --strict "$sender"/*.py
      uv run --project {{agent}} pytest -q -p no:cacheprovider "$sender"
    done
    dirs=(waf/requests/generated waf/requests/eval-v1 waf/requests/train-v1 waf/requests/types-v1 waf/requests/pairs-v1)
    if ! git diff --quiet -- "${dirs[@]}" || [ -n "$(git ls-files --others --exclude-standard -- "${dirs[@]}")" ]; then
      echo "요청 세트가 생성기 결과와 다르다. just reqset 결과를 커밋한다." >&2
      git status --short -- "${dirs[@]}" >&2
      exit 1
    fi

# 분석 결과를 정답과 비교해 점수를 낸다. 예: just eval-score eval/examples/golden eval/examples/results.jsonl test
eval-score golden results split:
    uv run --project {{agent}} python eval/score.py "{{golden}}" "{{results}}" --split {{split}}

# 로컬에서 보낸 원자료(experiments/run-eval-v1-local)로 정답 세트와 검토표를 다시 만든다
eval-golden:
    uv run --project {{agent}} python eval/build_golden.py

# 규칙으로 하는 분석(A2)의 답을 채점기가 읽는 파일로 쓴다. 예: just eval-rules eval/golden-v1/main validation results.jsonl
eval-rules golden split out:
    #!/usr/bin/env bash
    set -euo pipefail
    export DEFENSELOOP_EVAL_GOLDEN=$(realpath "{{golden}}") DEFENSELOOP_EVAL_SPLIT={{split}}
    export DEFENSELOOP_EVAL_RESULTS=$(realpath -m "{{out}}")
    if command -v cygpath >/dev/null; then
      DEFENSELOOP_EVAL_GOLDEN=$(cygpath -m "$DEFENSELOOP_EVAL_GOLDEN")
      DEFENSELOOP_EVAL_RESULTS=$(cygpath -m "$DEFENSELOOP_EVAL_RESULTS")
    fi
    cd {{control_plane}} && ./gradlew test --rerun --tests '*.RuleBaselineRunTest'

# 두 비교군을 같은 사건끼리 견줘 개선·악화를 판정한다. 기준이 먼저다. 예: just eval-compare <정답 폴더> a4.jsonl a5.jsonl test
eval-compare golden base new split:
    uv run --project {{agent}} python eval/compare.py "{{golden}}" "{{base}}" "{{new}}" --split {{split}}

# 채점기 검사. 예시 정답과 예시 결과의 점수가 손으로 센 값과 같은지 본다
eval-check:
    #!/usr/bin/env bash
    set -euo pipefail
    cfg={{agent}}/pyproject.toml
    uv run --project {{agent}} ruff format --check --config "$cfg" eval
    uv run --project {{agent}} ruff check --config "$cfg" eval
    uv run --project {{agent}} mypy --strict eval/golden.py eval/score.py eval/compare.py eval/test_score.py eval/test_compare.py \
      eval/app_impact.py eval/build_golden.py eval/test_app_impact.py eval/test_build_golden.py
    uv run --project {{agent}} pytest -q -p no:cacheprovider eval
    uv run --project {{agent}} python eval/build_golden.py --check

# 학습할 사건마다 에이전트와 같은 방법으로 문서를 찾는다. Docker가 떠 있어야 하고 Ollama에 bge-m3가 있어야 한다
training-documents version:
    uv run --project {{agent}} python training/build_records.py prepare {{version}}

# 로그와 확정한 정답으로 LoRA 학습 레코드를 다시 만든다
training-records version:
    uv run --project {{agent}} python training/build_records.py build {{version}}

# 지시문이나 지식 문서, 정답을 고친 뒤 학습 레코드를 처음부터 다시 만든다. 준비물은 training-documents와 같다
training-rebuild version: (training-documents version) (training-records version)

# 학습 레코드로 TRL이 읽는 파일을 만든다. 지시문이나 문서가 바뀌었으면 멈춘다. 예: just training-export s1-v3 <새 파일>
training-export version path:
    uv run --project {{agent}} python training/build_records.py export {{version}} "{{path}}"

# 로컬 QLoRA 확인에 쓸 모델을 받는다. 프리셋은 desktop-0.6b(1.5GB), laptop-4b(8.1GB)다. 처음에는 PyTorch 등 2.1GB도 받는다
qlora-download preset:
    uv run --project training python training/train_lora.py download {{preset}}

# 로컬 QLoRA로 학습하고, 새 프로세스에서 어댑터를 다시 불러 견준다. folder는 새 폴더다. 모델을 내려받지 않는다
qlora-check preset folder version="s1-v2":
    mkdir "{{folder}}"
    just training-export {{version}} "{{folder}}/records.jsonl"
    uv run --project training python training/train_lora.py train {{preset}} "{{folder}}/records.jsonl" "{{folder}}"
    uv run --project training python training/train_lora.py reload {{preset}} "{{folder}}/records.jsonl" "{{folder}}"

# GPU 서버에서 받은 결과 폴더를 이 PC의 MLflow에 적는다. store는 저장소 밖의 폴더다. 처음에는 MLflow(0.2GB)를 받는다
training-record folder store:
    uv run --script training/record_mlflow.py "{{folder}}" "{{store}}"

# 학습 레코드 생성기와 학습 스크립트 검사, 커밋된 레코드가 만든 결과와 같은지 검사. 학습 라이브러리는 받지 않는다
training-check:
    #!/usr/bin/env bash
    set -euo pipefail
    cfg={{agent}}/pyproject.toml
    uv run --project {{agent}} ruff format --check --config "$cfg" training
    uv run --project {{agent}} ruff check --config "$cfg" training
    # 생성기가 가져다 쓰는 파일도 함께 준다. 폴더가 나뉘어 있어 이름만으로는 찾지 못한다.
    uv run --project {{agent}} mypy --strict training/build_records.py training/test_build_records.py \
      training/train_lora.py training/test_train_lora.py \
      training/vllm_check.py training/test_vllm_check.py training/record_mlflow.py training/test_record_mlflow.py \
      eval/app_impact.py eval/golden.py eval/build_golden.py {{agent}}/tests/postgres.py \
      waf/requests/generate.py waf/requests/eval_v1.py waf/requests/eval_v1_values.py \
      waf/requests/train_v1.py waf/requests/train_v1_values.py \
      waf/requests/types_v1.py waf/requests/types_v1_values.py waf/requests/pairs_v1.py waf/requests/pairs_v1_values.py
    uv run --project {{agent}} pytest -q -p no:cacheprovider training
    for version in s1-v2 s1-v3 s1-v4; do
      uv run --project {{agent}} python training/build_records.py build $version --check
    done

# 모델마다 한 번 물어 이름과 답의 형식을 본다. 에이전트의 MODEL_NAME을 바꾸기 전에 돌린다. MODEL_URL과 MODEL_API_KEY를 넣는다
model-ready +models:
    uv run --project {{agent}} python release/ask.py check {{models}}

# 비교에 쓸 사건에 문서를 찾아 붙인다. 고정 테스트와 hold-out은 회차 직전에 한 번만 만든다. Docker와 Ollama(bge-m3)가 떠 있어야 한다
release-prepare folder="experiments/run-a4-a5-gpu":
    uv run --project {{agent}} python release/ask.py prepare "{{folder}}"

# 외부 시험 세트에 문서를 붙인다. sent는 just external-send의 결과 폴더, outside는 저장소 밖의 폴더다. Docker와 Ollama(bge-m3)가 떠 있어야 한다
external-prepare sent outside:
    uv run --project {{agent}} python release/external.py prepare "{{sent}}" "{{outside}}"

# 외부 시험 세트의 점수를 다시 낸다. outside에 입력과 GPU 서버에서 받은 답(results/)이 있어야 한다
external-score outside folder="experiments/run-a4-a5-gpu":
    uv run --project {{agent}} python release/external.py score "{{folder}}" "{{outside}}"

# 고른 후보를 배포해도 되는지 다시 판정한다. 0 통과, 1 불통과, 2 확인하지 못함
release-gate folder="experiments/run-a4-a5-gpu":
    uv run --project {{agent}} python release/gate.py judge "{{folder}}"

# 운영에서 모델이 분석한 사건을 저장소 밖의 새 폴더로 내보낸다. DATABASE_URL과 EMBEDDING_URL을 넣는다. DB는 읽기만 한다
shadow-export folder limit="100":
    uv run --project {{agent}} python release/shadow.py export "{{folder}}" --limit {{limit}}

# 내보낸 사건을 후보 모델에게 묻고 운영의 답과 갈린 사건을 적는다. MODEL_URL과 MODEL_API_KEY를 넣는다
shadow-ask folder model:
    uv run --project {{agent}} python release/ask.py ask "{{folder}}" shadow "{{model}}"
    uv run --project {{agent}} python release/shadow.py report "{{folder}}" "{{model}}"

# 가짜 모델과 실제 Model Gateway(nginx)로 비교부터 판정까지 연습한다. 판정은 "확인하지 못함"이어야 한다. Docker가 떠 있어야 한다
release-rehearsal:
    #!/usr/bin/env bash
    set -euo pipefail
    run() { uv run --project {{agent}} python "release/$1.py" "${@:2}"; }
    folder=$(mktemp -d)
    if command -v cygpath >/dev/null; then folder=$(cygpath -m "$folder"); fi
    trap 'run serve down; rm -rf "$folder"' EXIT
    MODEL_API_KEY="Aa$(openssl rand -hex 16)"
    export MODEL_API_KEY MODEL_URL=http://127.0.0.1:8080/v1
    mkdir -p "$folder/round/inputs" "$folder/s1-v2" "$folder/s1-v3"
    cp experiments/run-agent-v1-local/inputs/{validation.jsonl,snapshot.txt} "$folder/round/inputs/"
    adapters=()
    for version in s1-v2 s1-v3; do
      echo "$version" >"$folder/$version/adapter_model.safetensors"
      adapters+=("$version=$folder/$version")
    done
    run serve up "$folder/round" "${adapters[@]}" --fake
    run serve exposure "$folder/round" | tail -n 1
    mapfile -t models < <(run serve names "${adapters[@]}" | tr -d '\r')
    models=("Qwen/Qwen3-4B-Instruct-2507" "${models[@]}")
    run ask check "${models[@]}"
    for ids in 1 2 3; do
      for model in "${models[@]}"; do run ask ask "$folder/round" validation "$model" --ids $ids | tail -n 1; done
    done
    run gate choose "$folder/round"
    code=0
    run gate judge "$folder/round" || code=$?
    [ "$code" = 2 ] || { echo "연습의 판정이 2(확인하지 못함)가 아니라 $code다"; exit 1; }

# 비교 실행기, 릴리스 게이트, shadow 검사. Docker가 떠 있어야 한다
release-check:
    #!/usr/bin/env bash
    set -euo pipefail
    cfg={{agent}}/pyproject.toml
    uv run --project {{agent}} ruff format --check --config "$cfg" release experiments/run-agent-v1-local/run.py
    uv run --project {{agent}} ruff check --config "$cfg" release experiments/run-agent-v1-local/run.py
    # 가져다 쓰는 파일도 함께 준다. 폴더가 나뉘어 있어 이름만으로는 찾지 못한다.
    uv run --project {{agent}} mypy --strict release/*.py experiments/run-agent-v1-local/run.py \
      eval/golden.py eval/score.py eval/compare.py training/train_lora.py training/vllm_check.py \
      training/build_records.py eval/app_impact.py eval/build_golden.py \
      waf/requests/generate.py waf/requests/eval_v1.py waf/requests/eval_v1_values.py \
      waf/requests/train_v1.py waf/requests/train_v1_values.py waf/requests/types_v1.py waf/requests/types_v1_values.py \
      {{agent}}/tests/postgres.py {{agent}}/tests/test_search.py
    uv run --project {{agent}} pytest -q -p no:cacheprovider release

# 로그 폭주 시험에 쓸 가짜 CloudWatch Logs 서버를 띄운다. 예: just flood-server <새 폴더> --start-in 120
flood-server folder *options:
    uv run --project {{agent}} python experiments/run-log-flood-local/log_server.py "{{folder}}" {{options}}

# 로그 폭주 시험의 앱을 띄운다. 새 DB를 함께 띄우고, 끄면 DB도 지운다. AWS가 아니라 flood-server를 읽는다. Docker가 떠 있어야 한다
flood-app:
    cd {{control_plane}} && ./gradlew bootTestRun --args='--spring.profiles.active=flood --server.address=127.0.0.1'

# 로그 폭주 시험의 유실, 중복, 지연을 잰다. DATABASE_URL에 앱의 DB를 넣는다. folder는 flood-server가 남긴 폴더다
flood-measure folder:
    uv run --project {{agent}} python experiments/run-log-flood-local/measure.py "{{folder}}"

# 로그 폭주 시험 도구 검사. Docker가 떠 있어야 한다
flood-check:
    #!/usr/bin/env bash
    set -euo pipefail
    cfg={{agent}}/pyproject.toml
    dir=experiments/run-log-flood-local
    uv run --project {{agent}} ruff format --check --config "$cfg" "$dir"
    uv run --project {{agent}} ruff check --config "$cfg" "$dir"
    MYPYPATH={{agent}}/tests uv run --project {{agent}} mypy --strict "$dir"
    uv run --project {{agent}} pytest -q -p no:cacheprovider "$dir"

# 통신 시험용 프로브(deploy/base/shop/probe.py) 검사. 컨테이너에서는 표준 라이브러리만으로 돈다
probe-check:
    #!/usr/bin/env bash
    set -euo pipefail
    cfg={{agent}}/pyproject.toml
    dir=deploy/base/shop
    uv run --project {{agent}} ruff format --check --config "$cfg" "$dir"
    uv run --project {{agent}} ruff check --config "$cfg" "$dir"
    uv run --project {{agent}} mypy --strict "$dir/probe.py" "$dir/test_probe.py"
    uv run --project {{agent}} pytest -q -p no:cacheprovider "$dir"

# 재학습한 어댑터에 묻고 판정하는 스크립트(experiments/run-retrain-gpu) 검사. 가져다 쓰는 원인 분석 스크립트도 함께 본다
retrain-check:
    #!/usr/bin/env bash
    set -euo pipefail
    cfg={{agent}}/pyproject.toml
    dir=experiments/run-retrain-gpu
    probe=experiments/probe-attack-or-benign
    uv run --project {{agent}} ruff format --check --config "$cfg" "$dir" "$probe"
    uv run --project {{agent}} ruff check --config "$cfg" "$dir" "$probe"
    # 가져다 쓰는 파일도 함께 준다. 폴더가 나뉘어 있어 이름만으로는 찾지 못한다. release/ask.py는 probe의 ask.py와
    # 이름이 같아 주지 않는다(retrain.py가 따로 실행한다).
    uv run --project {{agent}} mypy --strict "$dir/retrain.py" "$dir/test_retrain.py" \
      "$probe/bf16.py" "$probe/ask.py" "$probe/tally.py" release/fake_vllm.py experiments/run-agent-v1-local/run.py \
      eval/score.py eval/golden.py eval/build_golden.py eval/app_impact.py \
      training/build_records.py training/train_lora.py {{agent}}/tests/postgres.py \
      waf/requests/generate.py waf/requests/eval_v1.py waf/requests/eval_v1_values.py \
      waf/requests/train_v1.py waf/requests/train_v1_values.py \
      waf/requests/types_v1.py waf/requests/types_v1_values.py waf/requests/pairs_v1.py waf/requests/pairs_v1_values.py
    uv run --project {{agent}} pytest -q -p no:cacheprovider "$dir"
    bash -n "$dir/retrain.sh"

# CRS 규칙 설명(services/agent/knowledge/crs-rules.jsonl)을 로컬 Coraza 이미지의 규칙 파일에서 만든다
knowledge-crs:
    #!/usr/bin/env bash
    set -euo pipefail
    image=$(sed -n 's/^ *image: *\(ghcr\.io\/coreruleset\/coraza-crs:[^ ]*\).*/\1/p' deploy/overlays/local/coraza.yaml)
    version=$(sed 's/.*coraza-crs:\([0-9.]*\)-.*/\1/' <<<"$image")
    MSYS_NO_PATHCONV=1 docker run --rm --entrypoint tar "$image" -C /opt/coraza/owasp-crs -cf - rules \
      | uv run --project {{agent}} python -m defenseloop_agent.crs_rules "$version" {{agent}}/knowledge/crs-rules.jsonl

# 분석 에이전트를 띄운다(127.0.0.1:8091). MODEL_NAME, MODEL_MAX_INPUT_CHARS와, 문서를 찾으려면 DATABASE_URL이 필요하다
agent-serve:
    uv run --project {{agent}} python -m defenseloop_agent.server

# 근거 문서를 색인한다. DATABASE_URL이 필요하고, 임베딩 서버는 EMBEDDING_URL(기본은 로컬 Ollama)과 EMBEDDING_MODEL로 바꾼다
knowledge-index:
    uv run --project {{agent}} python -m defenseloop_agent.search index {{agent}}/knowledge

# 근거 문서를 글로 찾아 본다. 예: just knowledge-search "정상 요청이 막혔을 때"
knowledge-search text:
    uv run --project {{agent}} python -m defenseloop_agent.search search "{{text}}"

# 근거 검색의 recall@k를 다시 잰다. Docker와 Ollama(bge-m3)가 떠 있어야 한다
knowledge-measure:
    PYTHONUTF8=1 uv run --project {{agent}} python experiments/probe-evidence-search/run.py
    npx prettier --write experiments/probe-evidence-search/results --log-level warn

# 지금 바뀐 파일에서 새로 생긴 중복만 실패
dup:
    npx jscpd --changed --fail-on-new-clones

# CI용: 기준 브랜치에 없던 중복만 실패
dup-ci base="origin/main":
    npx jscpd --baseline-from-ref {{base}} --fail-on-new-clones

console-build:
    cd {{console}} && npx next build

# 콘솔 계정(operator 또는 auditor)의 비밀번호를 화면에 보이지 않게 받아 해시를 출력한다. 파일은 고치지 않는다.
console-login account:
    uv run --project {{agent}} python scripts/console-login.py {{account}}

# control-plane을 local 프로필로 띄운다. DB는 Testcontainers가 만들어 끄면 지운다.
# .env에서는 계정 해시와 NVD 키 줄만 넘긴다. NVD 키는 수집기를 켰을 때(DEFENSELOOP_COLLECTOR_ENABLED=true)만 쓴다.
control-plane-run env=".env" profiles="local":
    #!/usr/bin/env bash
    set -euo pipefail
    while IFS='=' read -r name value; do
      export "$name=$value"
    done < <(tr -d '\r' < "{{env}}" | grep -E '^(CONSOLE_[A-Z]+_PASSWORD_HASH|NVD_API_KEY)=' || true)
    # WAF 로그의 계정 번호를 해시하는 키. DB가 새로 생기므로 키도 새로 만든다. WAF 로그를 읽는 프로필(kind, aws)만 쓴다.
    WAF_LOG_ACCOUNT_KEY=$(head -c 24 /dev/urandom | base64 | tr -d '/+=')
    export WAF_LOG_ACCOUNT_KEY
    cd {{control_plane}} && ./gradlew bootTestRun --args='--spring.profiles.active={{profiles}}'

# just local-up을 먼저 돌린다. Coraza는 http://localhost:18090으로 부른다(IP로 부르면 920350에 걸린다). 실행기와 로그 읽기 토큰은 8시간 뒤 끝나므로 그 뒤에는 다시 띄운다.
# control-plane을 로컬 kind의 Coraza에 연결해 띄운다. 승인하면 WAF 정책이 실제로 바뀐다.
control-plane-run-kind env=".env":
    #!/usr/bin/env bash
    set -euo pipefail
    ctx=kind-{{kind_cluster}}
    cluster() { kubectl config view --raw --minify --context $ctx -o jsonpath="{.clusters[0].cluster.$1}"; }
    CORAZA_KUBERNETES_URL=$(cluster server)
    CORAZA_KUBERNETES_CA=$(cluster certificate-authority-data)
    CORAZA_TOKEN=$(kubectl --context $ctx -n defenseloop create token waf-executor --duration=8h)
    CORAZA_LOG_TOKEN=$(kubectl --context $ctx -n defenseloop create token waf-log-reader --duration=8h)
    CORAZA_WAF_URL=http://127.0.0.1:18090
    export CORAZA_KUBERNETES_URL CORAZA_KUBERNETES_CA CORAZA_TOKEN CORAZA_LOG_TOKEN CORAZA_WAF_URL
    kubectl --context $ctx -n lab port-forward service/coraza 18090:8080 >/dev/null &
    forward=$!
    trap "kill $forward 2>/dev/null || true" EXIT
    sleep 2
    kill -0 $forward 2>/dev/null || { echo "Coraza로 가는 포트 18090을 열지 못했다." >&2; exit 1; }
    just control-plane-run "{{env}}" local,kind

# 로컬 Coraza의 정책을 처음 상태(모든 규칙이 관측)로 되돌린다. control-plane-run-kind로 바꾼 것을 치울 때 쓴다.
local-policy-reset:
    kubectl --context kind-{{kind_cluster}} -n lab patch configmap coraza-policy --type=merge -p '{"data":{"defenseloop.conf":null}}'

# 로컬 kind 환경을 만들고 매니페스트를 적용한다. 다른 클러스터를 건드리지 않도록 context를 고정한다.
local-up:
    #!/usr/bin/env bash
    set -euo pipefail
    ctx=kind-{{kind_cluster}}
    kind get clusters | grep -qx {{kind_cluster}} || kind create cluster --name {{kind_cluster}} --config deploy/overlays/local/kind-cluster.yaml
    kubectl --context $ctx apply -f deploy/base/namespaces.yaml
    if ! kubectl --context $ctx -n defenseloop get secret postgres-credentials >/dev/null 2>&1; then
      kubectl --context $ctx -n defenseloop create secret generic postgres-credentials \
        --from-literal=password="$(head -c 24 /dev/urandom | base64 | tr -d '/+=')"
    fi
    kubectl --context $ctx apply -k deploy/overlays/local
    # 전에 쓰던 정책. 남아 있으면 같은 네임스페이스의 통신이 모두 열린다. apply는 없어진 것을 지우지 않는다.
    kubectl --context $ctx -n defenseloop delete networkpolicy same-namespace --ignore-not-found
    kubectl --context $ctx -n lab rollout status deployment/juice-shop --timeout=300s
    kubectl --context $ctx -n lab rollout status deployment/coraza --timeout=300s
    kubectl --context $ctx -n defenseloop rollout status statefulset/postgres --timeout=300s

# 컨테이너 이미지 두 개를 만든다. 이 PC에만 두고 올리지 않는다.
images:
    docker build -f {{control_plane}}/Dockerfile -t defenseloop/control-plane:local .
    docker build -f {{agent}}/Dockerfile -t defenseloop/agent:local .

# just local-up과 just images를 먼저 돌린다. analysis는 rules(정해 둔 규칙)나 agent(Ollama의 모델). 계정 해시는 .env에서 읽는다.
# 역할마다 Pod를 따로 띄운다. 비밀번호는 처음 한 번 만들어 Secret에만 둔다.
local-roles analysis="rules" env=".env":
    #!/usr/bin/env bash
    set -euo pipefail
    k() { kubectl --context kind-{{kind_cluster}} -n defenseloop "$@"; }
    sql() { k exec -i postgres-0 -- psql -q -v ON_ERROR_STOP=1 -U defenseloop -d defenseloop >/dev/null; }
    case "{{analysis}}" in
      rules) setting=DEFENSELOOP_ANALYSIS_RULES_ENABLED=true ;;
      agent) setting=DEFENSELOOP_ANALYSIS_AGENT_URL=http://agent:8091 ;;
      *) echo "analysis는 rules나 agent다: {{analysis}}" >&2; exit 1 ;;
    esac
    hash() { tr -d '\r' < "{{env}}" | sed -n "s/^CONSOLE_$1_PASSWORD_HASH=//p"; }
    operator=$(hash OPERATOR)
    auditor=$(hash AUDITOR)
    [ -n "$operator" ] && [ -n "$auditor" ] || { echo "{{env}}에 콘솔 계정 해시가 없다. just console-login으로 만든다." >&2; exit 1; }
    # NetworkPolicy에는 이름을 쓸 수 없어 지금 주소를 알아낸다. PC마다 다르다.
    node=$(k get nodes -o jsonpath='{.items[0].status.addresses[?(@.type=="InternalIP")].address}')
    host=$(docker exec {{kind_cluster}}-control-plane getent ahostsv4 host.docker.internal | awk 'NR == 1 { print $1 }' || true)
    [ -n "$node" ] && [ -n "$host" ] || { echo "노드나 이 PC의 주소를 알아내지 못했다(host.docker.internal은 Docker Desktop에만 있다)." >&2; exit 1; }

    kind load docker-image defenseloop/control-plane:local defenseloop/agent:local --name {{kind_cluster}}
    for role in control-plane log-collector waf-executor network-policy-executor agent knowledge-indexer; do
      if ! k get secret "db-$role" >/dev/null 2>&1; then
        k create secret generic "db-$role" --from-literal=password="$(head -c 24 /dev/urandom | base64 | tr -d '/+=')"
      fi
      password=$(k get secret "db-$role" -o jsonpath='{.data.password}' | base64 -d)
      account="defenseloop_${role//-/_}"
      sql <<<"SELECT 'CREATE ROLE $account' WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '$account') \gexec
    ALTER ROLE $account LOGIN PASSWORD '$password';"
    done
    # WAF 로그의 계정 번호를 해시하는 키. 바꾸면 하루 동안 한 계정이 둘로 세어질 수 있어 처음 한 번만 만든다.
    k get secret waf-log-account >/dev/null 2>&1 || k create secret generic waf-log-account \
      --from-literal=key="$(head -c 24 /dev/urandom | base64 | tr -d '/+=')"
    k create secret generic console-accounts --from-literal=operator="$operator" --from-literal=auditor="$auditor" \
      --dry-run=client -o yaml | k apply -f -
    k create configmap analysis --from-literal="$setting" --dry-run=client -o yaml | k apply -f -
    sed -e "s/NODE_IP/$node/" -e "s/HOST_IP/$host/" deploy/overlays/local/roles/host-egress.yaml | k apply -f -
    # 네트워크 정책 실행기는 just local-shop이 띄운다. 떠 있으면 함께 새 이미지로 바꾼다.
    apps="control-plane log-collector waf-executor agent network-policy-executor"
    running=$(k get deployment $apps -o name --ignore-not-found)
    kubectl --context kind-{{kind_cluster}} apply -k deploy/overlays/local/roles
    # 이미지 태그와 Secret 이름이 그대로라, 이미 떠 있던 것은 다시 띄워야 새 것을 쓴다.
    [ -z "$running" ] || k rollout restart $running
    # 스키마가 올라오는 대로 넣는다. 자산이 없을 때 생긴 사건은 사람에게 가고, 나중에 넣어도 풀리지 않는다.
    seeded=
    for _ in $(seq 120); do
      sql 2>/dev/null <<<"INSERT INTO asset (id, kind, name, environment) VALUES
      ('asset-coraza-crs', 'WAF_WEB_ACL', 'coraza', 'LOCAL'), ('asset-juice-shop', 'WEB_APP', 'juice-shop', 'LOCAL')
      ON CONFLICT DO NOTHING;" && seeded=yes && break
      sleep 1
    done
    [ -n "$seeded" ] || { echo "2분이 지나도 자산을 넣지 못했다. control-plane Pod의 migrate 컨테이너 로그를 본다." >&2; exit 1; }
    started=$(k get deployment $apps -o name --ignore-not-found)
    for app in $started; do k rollout status "$app" --timeout=300s; done

# just local-roles를 먼저 돌린다. 시험용 서비스의 이미지(python)는 kind 노드가 Docker Hub에서 받는다.
# 내부 통신 정책을 시험하는 서비스 셋(shop)과 네트워크 정책 실행기를 띄우고, 로그 수집기가 그 통신을 시험하게 한다.
local-shop:
    #!/usr/bin/env bash
    set -euo pipefail
    k() { kubectl --context kind-{{kind_cluster}} -n defenseloop "$@"; }
    k get secret db-network-policy-executor >/dev/null # 없으면 여기서 멈춘다. just local-roles가 만든다
    # 시험을 시작하기 전에 넣는다. 자산이 없을 때 생긴 사건은 사람에게 가고, 나중에 넣어도 풀리지 않는다.
    k exec -i postgres-0 -- psql -q -v ON_ERROR_STOP=1 -U defenseloop -d defenseloop <<<"INSERT INTO asset (id, kind, name, environment)
      VALUES ('asset-shop', 'K8S_NAMESPACE', 'shop', 'LOCAL') ON CONFLICT DO NOTHING;"
    running=$(k get deployment network-policy-executor -o name --ignore-not-found)
    kubectl --context kind-{{kind_cluster}} apply -k deploy/overlays/local/shop
    for service in web orders ledger; do k -n shop rollout status "deployment/$service" --timeout=300s; done
    # 두 Pod는 통신을 시험할 곳(ConfigMap connectivity)을 뜰 때만 읽는다.
    k rollout restart deployment/log-collector $running
    for app in log-collector network-policy-executor; do k rollout status "deployment/$app" --timeout=300s; done

# just local-shop으로 띄운 것을 지우고, 로그 수집기가 WAF 로그만 읽게 되돌린다. 자산과 사건, DB 계정은 남는다.
local-shop-down:
    kubectl --context kind-{{kind_cluster}} delete -k deploy/overlays/local/shop --ignore-not-found
    kubectl --context kind-{{kind_cluster}} -n defenseloop rollout restart deployment/log-collector
    kubectl --context kind-{{kind_cluster}} -n defenseloop rollout status deployment/log-collector --timeout=300s

# 역할별로 띄운 control-plane의 콘솔을 http://127.0.0.2:8080에 연다. 끄려면 Ctrl+C.
local-console:
    kubectl --context kind-{{kind_cluster}} -n defenseloop port-forward --address 127.0.0.2 service/control-plane 8080:8080

# 역할별 Pod의 통신, DB 권한, 토큰을 점검한다. just local-roles를 먼저 돌린다. just local-shop까지 돌렸으면 네트워크 정책 실행기도 본다.
local-roles-check:
    KIND_CLUSTER={{kind_cluster}} bash scripts/local-roles-check.sh

# just local-roles를 먼저 돌린다. 문서를 바꿨으면 just images부터 한다. Ollama의 bge-m3가 필요하다.
# 근거 문서를 kind의 DB에 색인한다. 에이전트에게 분석을 맡기려면 처음 한 번은 돌려야 한다.
local-knowledge-index:
    #!/usr/bin/env bash
    set -euo pipefail
    k() { kubectl --context kind-{{kind_cluster}} -n defenseloop "$@"; }
    job=$(k create -f deploy/overlays/local/roles/knowledge-index.yaml -o name)
    until state=$(k get "$job" -o jsonpath='{.status.conditions[*].type}') && [[ "$state" =~ Complete|Failed ]]; do sleep 2; done
    k logs "$job" || true
    [[ "$state" != *Failed* ]] || { echo "색인하지 못했다: $job" >&2; exit 1; }

# 로컬 환경 점검(NetworkPolicy, Coraza 규칙 기록과 정책 반영, WAF 실행기 권한, pgvector)
local-check:
    bash scripts/local-check.sh

# Model Gateway(nginx) 설정을 가짜 vLLM 앞에 띄워 노출 경로를 점검한다. Docker가 떠 있어야 한다.
model-gateway-check:
    uv run --project {{agent}} python scripts/model-gateway-selftest.py

# 로컬 kind 클러스터를 지운다(DB 데이터도 지워진다)
local-down:
    kind delete cluster --name {{kind_cluster}}

# Terraform 포맷과 문법 검사. 자격 증명 없이 돈다.
tf-check:
    #!/usr/bin/env bash
    set -euo pipefail
    terraform fmt -check -recursive infra/terraform
    for dir in infra/terraform/*/; do
      terraform -chdir="$dir" init -backend=false -input=false >/dev/null
      terraform -chdir="$dir" validate
    done

# AWS 스택의 plan 파일만 만든다. apply·destroy 레시피는 두지 않는다(사람이 plan을 검토하고 직접 적용).
# 예: just aws-plan mini-stack
aws-plan stack profile="defenseloop":
    #!/usr/bin/env bash
    set -euo pipefail
    cd infra/terraform/{{stack}}
    export AWS_PROFILE={{profile}}
    terraform init -input=false
    terraform plan -input=false -out={{stack}}.tfplan

# 미니 스택의 AWS WAF(모든 규칙이 관측)로 요청 세트를 보내, 걸린 규칙과 로그가 늦는 정도를 잰다
aws-measure:
    uv run --project {{agent}} python scripts/with-mini-stack.py uv run --project {{agent}} python experiments/probe-aws-waf-request-set/run.py

# 평가용 요청 세트 v1을 분할마다 따로 보내고 기록한다. mode는 observe(모든 규칙이 관측)나 block(공격을 찾는 규칙이 차단)
aws-measure-v1 mode:
    uv run --project {{agent}} python scripts/with-mini-stack.py uv run --project {{agent}} python experiments/probe-aws-waf-request-set/run.py v1 {{mode}}

# just aws-measure와 just normal-request-rules를 먼저 돌린다. 순서는 infra/terraform/mini-stack/README.md에 있다.
# control-plane을 미니 스택의 AWS WAF에 연결해 띄운다. 승인하면 Web ACL이 실제로 바뀐다.
control-plane-run-aws env=".env":
    uv run --project {{agent}} python scripts/with-mini-stack.py just control-plane-run "{{env}}" local,aws

# AWS 오버레이가 렌더링되는지 본다. 로컬 매니페스트를 가져다 바꾸므로 로컬 쪽만 고쳐도 깨질 수 있다. 클러스터 없이 돈다.
manifests-check:
    #!/usr/bin/env bash
    set -euo pipefail
    for dir in cluster db-setup roles models . monitoring; do
      kubectl kustomize "deploy/overlays/aws/$dir" >/dev/null
      echo "deploy/overlays/aws/$dir"
    done

# 아래 images-push와 eks-*는 EKS 회차에서 사람이 돌린다. 순서는 infra/terraform/eks-stack/README.md에 있다.

# just images로 만든 이미지를 GHCR에 올리고 digest를 deploy/overlays/aws/roles에 적는다. docker login ghcr.io를 먼저 한다.
images-push:
    #!/usr/bin/env bash
    set -euo pipefail
    file=deploy/overlays/aws/roles/kustomization.yaml
    for name in control-plane agent; do
      image=ghcr.io/gumwoo/defenseloop/$name
      docker tag "defenseloop/$name:local" "$image:$(git rev-parse --short HEAD)"
      digest=$(docker push "$image:$(git rev-parse --short HEAD)" | tee /dev/stderr | sed -n 's/.*digest: \(sha256:[0-9a-f]\{64\}\).*/\1/p')
      [ -n "$digest" ] || { echo "digest를 읽지 못했다: $image" >&2; exit 1; }
      sed -i "\#newName: $image\$#{n;s/sha256:[0-9a-f]*/$digest/}" "$file"
    done
    git diff --stat -- "$file"

# kubectl 컨텍스트 defenseloop-eks를 만들고 네임스페이스와 통신 경계를 넣는다. eks-stack을 만든 뒤 가장 먼저 돌린다.
eks-base:
    #!/usr/bin/env bash
    set -euo pipefail
    name=$(terraform -chdir=infra/terraform/eks-stack output -raw cluster_name)
    # update-kubeconfig는 현재 컨텍스트를 바꾼다. 컨텍스트를 적지 않은 다른 명령이 EKS로 가지 않게 되돌린다.
    before=$(kubectl config current-context 2>/dev/null || true)
    aws eks update-kubeconfig --name "$name" --alias {{eks_context}} --region ap-northeast-2 --profile defenseloop
    if [ -n "$before" ]; then kubectl config use-context "$before"; else kubectl config unset current-context; fi
    kubectl --context {{eks_context}} apply -k deploy/overlays/aws/cluster

# analysis는 rules(정해 둔 규칙)나 agent(vLLM의 모델). GPU를 켜기 전에는 rules로 띄우고, 서빙이 뜨면 agent로 다시 돌린다. normal은 정상 요청에 걸린 규칙 목록이고 되돌리기를 일부러 만들 때만 바꾼다.
# 역할별 Pod와 shop을 띄운다. 비밀번호와 키는 처음 한 번 만들어 Secret에만 두고, RDS와 WAF의 값은 Terraform 출력에서 읽는다.
eks-roles analysis="rules" env=".env" normal="policies/aws-managed-normal-request-rules.json":
    #!/usr/bin/env bash
    set -euo pipefail
    # Git Bash가 /로 시작하는 값을 Windows 경로로 바꾸지 않게 한다. 비밀번호와 키도 인자로 넘긴다.
    export MSYS_NO_PATHCONV=1
    k() { kubectl --context {{eks_context}} -n defenseloop "$@"; }
    put() { k create "$@" --dry-run=client -o yaml | k apply -f -; }
    out() { terraform -chdir=infra/terraform/"$1" output -raw "$2"; }
    random() { head -c 24 /dev/urandom | base64 | tr -d '/+='; }
    case "{{analysis}}" in
      rules) setting=DEFENSELOOP_ANALYSIS_RULES_ENABLED=true ;;
      agent) setting=DEFENSELOOP_ANALYSIS_AGENT_URL=http://agent:8091 ;;
      *) echo "analysis는 rules나 agent다: {{analysis}}" >&2; exit 1 ;;
    esac
    hash() { tr -d '\r' < "{{env}}" | sed -n "s/^CONSOLE_$1_PASSWORD_HASH=//p"; }
    operator=$(hash OPERATOR)
    auditor=$(hash AUDITOR)
    [ -n "$operator" ] && [ -n "$auditor" ] || { echo "{{env}}에 콘솔 계정 해시가 없다. just console-login으로 만든다." >&2; exit 1; }
    if grep -q 'sha256:0\{64\}' deploy/overlays/aws/roles/kustomization.yaml; then
      echo "올린 이미지의 digest가 없다. just images와 just images-push를 먼저 돌린다." >&2; exit 1
    fi

    db=$(out mgmt-base db_address)
    db_secret=$(out mgmt-base db_secret_arn)
    region=$(out mini-stack web_acl_arn | cut -d: -f4)
    log_group=$(out mini-stack waf_log_group)
    acl_name=$(out mini-stack web_acl_name)
    acl_id=$(out mini-stack web_acl_id)
    alb=$(out mini-stack alb_dns_name)
    owner=$(aws secretsmanager get-secret-value --secret-id "$db_secret" --query SecretString --output text --region "$region" --profile defenseloop \
      | uv run --project {{agent}} python -c 'import json, sys; print(json.load(sys.stdin)["password"], end="")')
    [ -n "$owner" ] || { echo "DB 소유 계정의 비밀번호를 읽지 못했다." >&2; exit 1; }

    put service externalname postgres --external-name "$db"
    put secret generic postgres-credentials --from-literal=password="$owner"
    put secret generic console-accounts --from-literal=operator="$operator" --from-literal=auditor="$auditor"
    put configmap analysis --from-literal="$setting"
    put configmap aws-waf --from-literal=AWS_WAF_REGION="$region" --from-literal=AWS_WAF_LOG_GROUP="$log_group" \
      --from-literal=AWS_WAF_WEB_ACL_NAME="$acl_name" --from-literal=AWS_WAF_WEB_ACL_ID="$acl_id" --from-literal=AWS_WAF_URL="http://$alb:80"
    # WAF 실행기가 재검증에 쓸 것. 이미지가 아니라 이 회차에 잰 것(just aws-measure)을 쓴다.
    sed -n 's/.*"date": "\([^"]*\)".*/재검증 기준: \1에 잰 기록. 이번 회차가 아니면 just aws-measure부터 다시 한다./p' experiments/probe-aws-waf-request-set/results/env.json
    # ALB가 WAF 앞에서 끊어 로그가 없는 요청이 있으면 빼고 넣는다. 그대로 두면 모든 승인이 로그를 기다리다 사람에게 넘어간다.
    requests=waf/requests/generated
    if grep -qv '"logRecords"' experiments/probe-aws-waf-request-set/results/requests.jsonl; then
      requests=$(cygpath -m "$(mktemp -d)")
      PYTHONUTF8=1 uv run --project {{agent}} python experiments/probe-aws-waf-request-set/reduced_set.py "$requests" | sed -n 's/ 이 터미널에서.*//p'
    fi
    put configmap waf-measured --from-file="$requests" --from-file=aws-managed-normal-request-rules.json="{{normal}}"
    for role in control-plane log-collector waf-executor network-policy-executor agent knowledge-indexer; do
      k get secret "db-$role" >/dev/null 2>&1 || k create secret generic "db-$role" --from-literal=password="$(random)"
    done
    # WAF 로그의 계정 번호를 해시하는 키. 로그 수집기와 WAF 실행기가 함께 쓴다.
    k get secret waf-log-account >/dev/null 2>&1 || k create secret generic waf-log-account --from-literal=key="$(random)"
    k get secret model-gateway-key >/dev/null 2>&1 || k create secret generic model-gateway-key --from-literal=key="$(random)"
    key=$(k get secret model-gateway-key -o jsonpath='{.data.key}' | base64 -d)
    kubectl --context {{eks_context}} -n serving create secret generic model-gateway-clients --dry-run=client -o yaml \
      --from-literal=clients.map="\"~^Bearer $key\$\" agent;" | kubectl --context {{eks_context}} apply -f -

    # 마이그레이션(V15)도 없는 계정을 만든다. 겹치지 않게 계정부터 만들고 앱을 띄운다. 자산은 스키마가 올라오면 같은 Job이 넣는다.
    k delete job db-setup --ignore-not-found
    kubectl --context {{eks_context}} apply -k deploy/overlays/aws/db-setup
    for _ in $(seq 60); do
      [[ "$(k logs job/db-setup 2>/dev/null)" == *"계정 준비됨"* ]] && ready=yes && break
      sleep 2
    done
    [ -n "${ready:-}" ] || { echo "2분이 지나도 DB 계정을 만들지 못했다. Job db-setup의 로그를 본다." >&2; exit 1; }

    # Secret과 ConfigMap의 이름이 그대로라, 이미 떠 있던 것은 다시 띄워야 새 값을 쓴다.
    up() {
      local selector=$1 running; shift
      running=$(k get deployment "$@" -o name --ignore-not-found)
      kubectl --context {{eks_context}} apply -k deploy/overlays/aws/roles -l "$selector"
      [ -z "$running" ] || k rollout restart $running
    }
    apps="control-plane log-collector network-policy-executor agent"
    up 'app!=waf-executor' $apps
    just _eks-job defenseloop db-setup
    for app in $apps; do k rollout status "deployment/$app" --timeout=300s; done
    for service in web orders ledger; do k -n shop rollout status "deployment/$service" --timeout=300s; done

    # WAF 실행기는 맨 뒤에 띄운다. 뜨자마자 남은 작업을 이어받아 시도(최대 3번)를 쓰므로, AWS에 닿지 않는 채로 띄우면 안 된다.
    # 로그 수집기는 뜨면 바로 로그를 읽고, 실패하면 10초 안에 적는다(AwsJsonApi의 연결 3초, 읽기 7초).
    sleep 20
    collector=$(k logs -l app=log-collector --tail=-1 --since=1m)
    if grep '로그를 읽지 못했다' <<< "$collector"; then
      echo "로그 수집기가 WAF 로그를 읽지 못한다. WAF 실행기는 새로 띄우지 않았다. 권한과 네트워크를 고치고 다시 돌린다." >&2; exit 1
    fi
    up 'app=waf-executor' waf-executor
    k rollout status deployment/waf-executor --timeout=300s

# 모델 파일이 든 볼륨을 만들고 Hugging Face에서 받아 채운다(10.35GB). GPU 노드를 켠 뒤에 돌린다.
eks-models:
    @kubectl --context {{eks_context}} get nodes -l defenseloop/node=gpu -o name | grep . || { echo "GPU 노드가 없다. 먼저 켠다." >&2; exit 1; }
    kubectl --context {{eks_context}} -n serving delete job model-files --ignore-not-found
    kubectl --context {{eks_context}} apply -k deploy/overlays/aws/models
    just _eks-job serving model-files

# 학습한 어댑터를 볼륨에 넣는다. name은 릴리스 게이트가 쓴 이름(a5-<버전>-<가중치 sha256의 앞 12자리>), folder는 adapter_config.json이 든 폴더다. just eks-models를 먼저 돌린다.
eks-adapter name folder:
    #!/usr/bin/env bash
    set -euo pipefail
    export MSYS_NO_PATHCONV=1
    k() { kubectl --context {{eks_context}} -n serving "$@"; }
    files="adapter_config.json adapter_model.safetensors"
    [[ "{{name}}" =~ ^[a-z0-9][a-z0-9.-]*$ ]] || { echo "이름은 영문 소문자, 숫자, 점, 하이픈만 쓴다: {{name}}" >&2; exit 1; }
    want=$(cd "{{folder}}" && sha256sum --text $files)
    weights=$(sed -n 's/ .*adapter_model.safetensors$//p' <<< "$want")
    name="{{name}}"
    [ "${name##*-}" = "${weights:0:12}" ] || { echo "이름의 끝이 가중치의 sha256과 다르다: $name (가중치 ${weights:0:12})" >&2; exit 1; }
    # 앞서 돌린 것이 지워지는 중이거나 도중에 실패해 남아 있으면 없어질 때까지 기다린다.
    k delete pod adapter-copy --ignore-not-found
    k apply -f deploy/overlays/aws/models/adapter-copy.yaml
    k wait --for=condition=Ready pod/adapter-copy --timeout=300s
    k exec adapter-copy -- mkdir -p "/models/adapters/{{name}}"
    tar -C "{{folder}}" -cf - $files | k exec -i adapter-copy -- tar -C "/models/adapters/{{name}}" -xf -
    got=$(k exec adapter-copy -- sh -c "cd /models/adapters/{{name}} && sha256sum $files")
    k delete pod adapter-copy --wait=false
    [ "$want" = "$got" ] || { echo "옮긴 파일이 원본과 다르다." >&2; exit 1; }
    echo "$got"

# vLLM과 Model Gateway, 임베딩 서버를 띄운다. just eks-roles와 just eks-models를 먼저 돌린다.
eks-serving:
    @! kubectl kustomize deploy/overlays/aws | grep ADAPTER_NAME || { echo "lora/kustomization.yaml에 어댑터 이름을 적지 않았다." >&2; exit 1; }
    kubectl --context {{eks_context}} apply -k deploy/overlays/aws
    kubectl --context {{eks_context}} -n serving rollout status deployment/embeddings --timeout=600s
    kubectl --context {{eks_context}} -n serving rollout status deployment/vllm --timeout=1800s

# 근거 문서를 RDS에 색인한다. 임베딩 서버가 떠 있어야 한다. 로컬 색인과 모델 이름이 달라 새 DB에서는 처음 한 번 돌려야 한다.
eks-knowledge-index:
    #!/usr/bin/env bash
    set -euo pipefail
    k() { kubectl --context {{eks_context}} -n defenseloop "$@"; }
    image=$(k get deployment agent -o jsonpath='{.spec.template.spec.containers[0].image}')
    job=$(sed -e "s#defenseloop/agent:local#$image#" -e '/imagePullPolicy: Never/d' -e 's#host.docker.internal:11434#embeddings.serving:8080#' \
      -e 's#activeDeadlineSeconds: 600#activeDeadlineSeconds: 3600#' \
      deploy/overlays/local/roles/knowledge-index.yaml | k create -f - -o name)
    just _eks-job defenseloop "${job#job.batch/}"

# Prometheus, Grafana, DCGM exporter를 띄운다. 실험 C를 할 때만 쓴다.
eks-monitoring:
    kubectl --context {{eks_context}} apply -k deploy/overlays/aws/monitoring
    kubectl --context {{eks_context}} -n monitoring rollout status deployment/prometheus --timeout=300s
    kubectl --context {{eks_context}} -n monitoring rollout status deployment/grafana --timeout=300s

# RDS에 소유 계정으로 psql을 연다. \q로 나가면 Pod도 지운다. 되돌리기를 세우거나 남은 기록을 볼 때 쓴다.
eks-psql:
    #!/usr/bin/env bash
    set -euo pipefail
    k() { kubectl --context {{eks_context}} -n defenseloop "$@"; }
    k delete pod psql --ignore-not-found
    k apply -f deploy/overlays/aws/db-setup/psql.yaml
    trap 'k delete pod psql --wait=false' EXIT
    k wait --for=condition=Ready pod/psql --timeout=120s
    k exec -it psql -- psql

# EKS의 콘솔을 http://127.0.0.2:8080에 연다. 끄려면 Ctrl+C.
eks-console:
    kubectl --context {{eks_context}} -n defenseloop port-forward --address 127.0.0.2 service/control-plane 8080:8080

# EKS의 Grafana를 http://127.0.0.1:3000에 연다. 끄려면 Ctrl+C.
eks-grafana:
    kubectl --context {{eks_context}} -n monitoring port-forward service/grafana 3000:3000

# 서빙과 모델 볼륨을 지운다. eks-stack을 destroy하기 전에 돌린다. 볼륨은 클러스터 안의 드라이버만 지울 수 있어 먼저 하지 않으면 AWS에 남는다.
eks-volumes-down:
    #!/usr/bin/env bash
    set -euo pipefail
    k() { kubectl --context {{eks_context}} "$@"; }
    k delete -k deploy/overlays/aws --ignore-not-found
    k -n serving delete pod adapter-copy --ignore-not-found
    k delete -k deploy/overlays/aws/models --ignore-not-found --timeout=300s
    for _ in $(seq 60); do
      left=$(k get persistentvolume -o name)
      [ -n "$left" ] || { echo "볼륨이 남지 않았다."; exit 0; }
      sleep 5
    done
    echo "5분이 지나도 볼륨이 남아 있다: $left" >&2
    exit 1

# Job이 끝날 때까지 기다려 로그를 보인다. 실패하면 멈춘다.
[private]
_eks-job namespace job:
    #!/usr/bin/env bash
    set -euo pipefail
    k() { kubectl --context {{eks_context}} -n {{namespace}} "$@"; }
    k get job {{job}} >/dev/null
    until state=$(k get job {{job}} -o jsonpath='{.status.conditions[*].type}') && [[ "$state" =~ Complete|Failed ]]; do
      [ "$SECONDS" -lt 4000 ] || { echo "한 시간이 넘어도 끝나지 않았다: {{namespace}}/{{job}}" >&2; exit 1; }
      sleep 3
    done
    k logs job/{{job}} || true
    [[ "$state" != *Failed* ]] || { echo "실패했다: {{namespace}}/{{job}}" >&2; exit 1; }

# AWS에 남은 리소스를 찾는다(조회만). terraform destroy 뒤에 돌린다.
aws-leftover-check:
    uv run --project {{agent}} python scripts/aws-leftover-check.py

# CI 필수 검사와 같은 내용
check: fmt-check lint test gen-check reqset-check eval-check training-check release-check flood-check probe-check retrain-check tf-check manifests-check dup
