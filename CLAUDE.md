# DefenseLoop

자체 호스팅 LLM으로 클라우드 보안 위협을 분석하고, 결정적 검증을 통과한 대응만 승인 후 적용하는 시스템.
1인 개발, 공개 저장소. 일정은 날짜 없이 개발계획 문서의 단계 순서로 진행한다.

## 기준 문서

- 무엇을 만드는가: `docs/planning/DefenseLoop_프로젝트_기획서_v0.4.md`
- 기술을 왜 골랐는가(유일한 기준): `docs/planning/DefenseLoop_기술선택_근거.md`. `research/`와 다르면 이 문서가 맞다.
- 단계 순서와 AWS 회차: `docs/planning/DefenseLoop_개발계획.md`
- 하네스와 코드 규칙의 이유: `docs/planning/DefenseLoop_개발하네스_설계.md`
- 기술 선택을 바꾸면 근거 문서를 같은 PR에서 고친다.

## 명령

모든 명령은 `just`로 부른다. 목록은 `just --list`.

- `just check`: PR 전에 통과해야 하는 전체 검사(포맷, 린트, 테스트, 생성 코드, 중복)
- `just test-one <파일>`: 파일 하나만 테스트
- `just arch`: 모듈 경계 검사
- `just gen`: `contracts/`와 콘솔 API 문서에서 코드 생성
- `just gen-api`: 콘솔 API(control-plane 응답 형식)를 바꾼 뒤 API 문서와 콘솔 타입을 다시 만든다. Docker가 떠 있어야 한다.
- control-plane 통합 테스트(`ControlPlaneApplicationTests`)는 Docker가 떠 있어야 한다.
- `just local-up` / `just local-check` / `just local-down`: 로컬 kind 환경(Juice Shop, Coraza, PostgreSQL). kubectl은 항상 `--context kind-defenseloop`로 부른다.

## 구조

- `services/control-plane`: Spring Boot. 패키지 하나가 Spring Modulith 모듈 하나다.
  허용 의존은 각 모듈의 `package-info.java`에 있고 `just arch`가 검사한다.
- `services/agent`: Python 분석 에이전트(src 레이아웃, uv)
- `apps/console`: Next.js 정적 export. 서버 런타임을 두지 않는다.
- `contracts/`: 서비스 사이 데이터 형식의 원본. 타입을 손으로 다시 쓰지 않는다.
- `policies/`: 허용 대응 템플릿, 정상 요청에 걸린 규칙 목록, 통신 매트릭스, 대량 조회를 셀 API와 기준값. control-plane이 빌드할 때 넣는다. 규칙 목록은 `just normal-request-rules`로 만든다.
- `release/`: 모델 비교, 릴리스 게이트, shadow. 고정 테스트와 hold-out은 모델마다 한 번만 묻는다(`docs/design/model-release.md`)
- `infra/`, `deploy/`: Terraform과 Kubernetes 매니페스트(필요해지는 단계에서 만든다)

## 코드에서 알 수 없는 규칙

- LLM 출력은 신뢰하지 않는 입력이다. `analysis`는 `execution`에 의존할 수 없고, 실행은 `validation`을 통과한 계획만 받는다.
- 데이터 형식을 바꿀 때는 `contracts/`의 스키마를 고치고 `just gen`을 돌린다. `generated/`는 직접 고치지 않는다(hook이 막는다).
- 이미 있는 DB 마이그레이션은 고치지 않고 새 버전을 추가한다.
- 실험 수치는 원자료(`experiments/`의 결과 파일)가 있을 때만 문서에 쓴다. 예측치는 "예측"이라고 표시한다.
- 공개 저장소다. AWS 계정 ID, 시크릿, 라이선스상 재배포가 안 되는 데이터셋 원본(CTIBench 등)을 커밋하지 않는다.

## 인프라

- Claude는 `terraform apply/destroy`, `kubectl apply/delete`, 리소스를 바꾸는 `aws` 명령을 실행하지 않는다.
  plan과 diff까지만 만들고 사람이 적용한다(`.claude/hooks/infra-guard.mjs`가 막는다).
- AWS는 회차 단위로 쓴다: apply → 검증 → destroy. 회차와 시간 상한은 개발계획 문서에 있다.

## Git

- GitHub Flow. `main`에 직접 커밋하지 않는다. 브랜치 접두사: `feat/` `fix/` `infra/` `exp/` `docs/` `chore/`
- 커밋 메시지는 Conventional Commits, PR은 squash merge.
