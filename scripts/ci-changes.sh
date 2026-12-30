#!/usr/bin/env bash
# PR이 바꾼 경로를 보고 CI에서 어떤 작업을 돌릴지 정한다. 출력은 GITHUB_OUTPUT 형식(key=true|false).
# 사용: scripts/ci-changes.sh <git diff 인자...>   예: scripts/ci-changes.sh HEAD^1 HEAD
# 애매하면 돌리는 쪽으로 둔다. 이 스크립트가 실패하면 CI는 모든 작업을 돌린다.
set -euo pipefail

# -z: 한글 같은 파일명을 따옴표로 감싸지 않게 한다(감싸면 아래 ^ 규칙에 안 걸린다).
# --no-renames: 파일을 옮기면 새 경로만 나오므로, 원래 경로도 바뀐 것으로 본다.
files=$(git diff -z --no-renames --name-only "$@" | tr '\0' '\n')

matches() { grep -qE "$1" <<<"$files"; }

# 여러 작업이 함께 쓰는 것. 바뀌면 전부 돌린다.
shared='^(contracts/|justfile$|\.github/workflows/ci\.yml$|scripts/ci-changes\.sh$)'

decide() {
  if matches "$shared" || matches "$2"; then echo "$1=true"; else echo "$1=false"; fi
}

# control-plane 테스트는 docs/design/의 상태 전이표와 검증 규칙표를 읽고(IncidentStateTest, PlanValidatorTest), 비밀번호 생성 스크립트를 실행하고(ConsoleLoginTest),
# 콘솔 API 문서가 코드와 같은지 보고(ConsoleApiDocumentTest), 로컬 Coraza 설정으로 컨테이너를 띄운다(CorazaAdapterContainerTest, ReverificationContainerTest).
# 허용 템플릿과 정상 요청에 걸린 규칙(policies/), 재검증에 보내는 요청 세트는 빌드할 때 넣고, 규칙 고르기는 실험의 측정 기록과 대조한다(RulePlannerTest).
# 통신 시험용 서비스의 매니페스트와 네트워크 정책 실행기의 권한, 설정이 통신 매트릭스(policies/)와 같은지 보고, 그 프로브를 띄워 답을 읽는다(ShopManifestTest, ConnectivityRunsTest).
# AWS 규칙을 나눈 것은 미니 스택의 정책 규칙 목록, 차단 실행의 규칙 목록과 대조한다(WafRuleKindTest).
aws_rules='infra/terraform/mini-stack/request-form-rules\.json$|experiments/probe-aws-waf-request-set/results-v1/block/env\.json$'
aws_measurements='experiments/probe-aws-waf-request-set/results/'
rule_measurements='experiments/probe-coraza-policy-reload/results/'
# 학습 레코드의 답을 검증기와 로그 판정에 넣어 보고(TrainingAnswerTest, RuleAnalysisTest), 입력을 서버의 로그 파서와 대조한다(GoldenEvidenceTest).
# 평가 정답 세트의 근거를 서버의 로그 파서와 대조한다(GoldenEvidenceTest). 정답 세트가 원자료에서 다시 만들어지는지도 본다(just eval-check).
eval_records='experiments/run-eval-v1-local/results/'
train_records='experiments/run-(train|types|pairs)-v1-local/results/'
decide control-plane "^(services/control-plane/|docs/design/|scripts/console-login\.py$|apps/console/src/generated/openapi\.json$|deploy/overlays/local/coraza|deploy/overlays/local/shop/|deploy/base/shop/|deploy/base/network-policy-executor/|policies/|waf/requests/generated/|eval/golden-v1/|training/s1-v|$eval_records|$train_records|$rule_measurements|$aws_measurements|$aws_rules)"
# 요청 세트 생성기와 정상 요청에 걸린 규칙 목록은 agent의 uv 환경으로 검사한다(just reqset-check). 목록은 측정 기록, WAF 이미지,
# 미니 스택의 관리형 규칙 그룹 버전과 대조한다. 평가 채점기(eval/)도 같은 환경으로 검사한다(just eval-check). 채점기 테스트는 A2의 점수표가 그대로인지 본다.
# 학습 레코드는 요청 세트, 정답 세트, 보낸 기록에서 다시 만들어 견준다(just training-check).
# 릴리스 게이트는 배포할 vLLM과 Model Gateway의 설정을 읽는다(just release-check).
# 새 유형 세트와 외부 요청을 보내는 스크립트는 앞의 두 run.py를 가져다 쓴다(just reqset-check).
# 로그 폭주 시험 도구와 통신 시험용 프로브도 같은 환경으로 검사한다(just flood-check, just probe-check).
# 재학습한 어댑터를 묻는 스크립트는 원인 분석 스크립트와 8단계 비교·학습 기록을 읽는다(just retrain-check).
# agent 테스트는 control-plane의 마이그레이션으로 DB를 만들고(postgres.py), 규칙 설명이 AWS 규칙 목록을 모두 다루는지 본다(test_knowledge.py).
migrations='services/control-plane/src/main/resources/db/migration/'
decide agent "^(services/agent/|$migrations|$aws_rules|waf/requests/|eval/|training/|release/|policies/|deploy/base/shop/|deploy/overlays/local/coraza\.yaml$|deploy/overlays/aws/(vllm\.yaml|model-gateway\.conf)$|infra/terraform/mini-stack/variables\.tf$|$eval_records|$train_records|experiments/run-agent-v1-local/|experiments/run-eval-v1-local/a2-validation/|experiments/run-log-flood-local/|experiments/run-(types|external|pairs)-v1-local/|experiments/(run-retrain-gpu|probe-attack-or-benign|run-a4-a5-gpu|run-lora-gpu/results)/|experiments/run-(eval|train)-v1-local/run\.py$|$rule_measurements|$aws_measurements)"
# prettier는 저장소 전체를 보므로 console 작업에서 항상 돈다. 여기서는 eslint·tsc·next build만 정한다.
decide console '^(apps/console/|package\.json$|package-lock\.json$)'
# mini-stack은 Juice Shop 이미지를 deploy/base에서 읽는다. AWS 오버레이는 deploy/base와 deploy/overlays/local을 가져다 바꾼다(just manifests-check).
decide infra '^(infra/|deploy/)'
