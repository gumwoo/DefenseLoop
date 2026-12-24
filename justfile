# 모든 검사·생성·실행 명령은 여기에만 정의한다. 사람, Claude, lefthook, CI가 같은 레시피를 부른다.
# Windows에서는 Git Bash(sh)가 PATH에 있어야 한다.

control_plane := "services/control-plane"
agent := "services/agent"
console := "apps/console"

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
      waf/requests/eval_v1.py waf/requests/eval_v1_values.py waf/requests/test_eval_v1.py
    uv run --project {{agent}} pytest -q -p no:cacheprovider waf/requests
    uv run --project {{agent}} python waf/requests/normal_request_rules.py --check
    dirs=(waf/requests/generated waf/requests/eval-v1)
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
    cd {{control_plane}} && ./gradlew bootTestRun --args='--spring.profiles.active={{profiles}}'

# just local-up을 먼저 돌린다. Coraza는 http://localhost:18090으로 부른다(IP로 부르면 920350에 걸린다). 실행기와 로그 읽기 토큰은 8시간 뒤 끝나므로 그 뒤에는 다시 띄운다.
# control-plane을 로컬 kind의 Coraza에 연결해 띄운다. 승인하면 WAF 정책이 실제로 바뀐다.
control-plane-run-kind env=".env":
    #!/usr/bin/env bash
    set -euo pipefail
    ctx=kind-defenseloop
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
    kubectl --context kind-defenseloop -n lab patch configmap coraza-policy --type=merge -p '{"data":{"defenseloop.conf":null}}'

# 로컬 kind 환경을 만들고 매니페스트를 적용한다. 다른 클러스터를 건드리지 않도록 context를 고정한다.
local-up:
    #!/usr/bin/env bash
    set -euo pipefail
    ctx=kind-defenseloop
    kind get clusters | grep -qx defenseloop || kind create cluster --config deploy/overlays/local/kind-cluster.yaml
    kubectl --context $ctx apply -f deploy/base/namespaces.yaml
    if ! kubectl --context $ctx -n defenseloop get secret postgres-credentials >/dev/null 2>&1; then
      kubectl --context $ctx -n defenseloop create secret generic postgres-credentials \
        --from-literal=password="$(head -c 24 /dev/urandom | base64 | tr -d '/+=')"
    fi
    kubectl --context $ctx apply -k deploy/overlays/local
    kubectl --context $ctx -n lab rollout status deployment/juice-shop --timeout=300s
    kubectl --context $ctx -n lab rollout status deployment/coraza --timeout=300s
    kubectl --context $ctx -n defenseloop rollout status statefulset/postgres --timeout=300s

# 로컬 환경 점검(NetworkPolicy, Coraza 규칙 기록과 정책 반영, WAF 실행기 권한, pgvector)
local-check:
    bash scripts/local-check.sh

# Model Gateway(nginx) 설정을 가짜 vLLM 앞에 띄워 노출 경로를 점검한다. Docker가 떠 있어야 한다.
model-gateway-check:
    uv run --project {{agent}} python scripts/model-gateway-selftest.py

# 로컬 kind 클러스터를 지운다(DB 데이터도 지워진다)
local-down:
    kind delete cluster --name defenseloop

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

# AWS에 남은 리소스를 찾는다(조회만). terraform destroy 뒤에 돌린다.
aws-leftover-check:
    uv run --project {{agent}} python scripts/aws-leftover-check.py

# CI 필수 검사와 같은 내용
check: fmt-check lint test gen-check reqset-check eval-check flood-check tf-check dup
