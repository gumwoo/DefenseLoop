# 역할별로 나눠 띄우기

control-plane 앱 하나를 설정(프로필)만 바꿔 control-plane, 로그 수집기, WAF 실행기, 취약점 수집기로 따로 띄우는 규칙이다. 나눈 이유는 [기술 선택 근거](../planning/DefenseLoop_기술선택_근거.md) 2-9절에, 역할마다 갖는 권한은 [기획서](../planning/DefenseLoop_프로젝트_기획서_v0.4.md) 4절에 있다.

- 역할은 `defenseloop.role`이 정한다. 역할 이름과 같은 프로필([`application-waf-executor.yaml`](../../services/control-plane/src/main/resources/application-waf-executor.yaml) 등)을 켜면 이 값이 들어간다.
- 맞지 않는 설정을 막는 것은 [`RoleConfiguration`](../../services/control-plane/src/main/java/io/github/gumwoo/defenseloop/RoleConfiguration.java)이다.

## 역할마다 하는 일

| 역할(`defenseloop.role`)  | 하는 일                                                                                        | 가져가는 작업                                                                               | 콘솔 API |
| ------------------------- | ---------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------- | -------- |
| `control-plane`           | 콘솔 API, 승인, 분석(에이전트를 부르거나 [정해 둔 규칙](rule-analysis.md)으로), 대응 작업 등록 | `ANALYZE`                                                                                   | 연다     |
| `log-collector`           | WAF 로그를 읽어 [사건 만들기](waf-incident.md)                                                 | 없음                                                                                        | 없음     |
| `vulnerability-collector` | [취약점 정보](vulnerability-collector.md)를 인터넷에서 받기. 로컬 기본 구성에는 띄우지 않는다  | 없음                                                                                        | 없음     |
| `waf-executor`            | [바꿀 규칙 정하기, 적용, 재검증, 되돌리기](response-worker.md)                                 | `PLAN`, `APPLY`, `BASELINE`, `CHANGE_POLICY`, `CONFIRM_PROPAGATION`, `REVERIFY`, `ROLLBACK` | 없음     |

- 첫 작업(`PLAN`, `APPLY`)을 넣는 것은 control-plane이다. 대응안 저장과 승인이 작업 등록과 한 트랜잭션이라 나눌 수 없다. 그래서 넣는 쪽([`ResponseJobs`](../../services/control-plane/src/main/java/io/github/gumwoo/defenseloop/response/ResponseJobs.java))과 처리하는 쪽([`ResponseWorker`](../../services/control-plane/src/main/java/io/github/gumwoo/defenseloop/response/ResponseWorker.java))을 나눴다. 그 뒤의 작업은 실행기가 앞 작업을 끝내면서 넣는다.
- 최대 시도를 다 쓴 작업도 그 종류를 가져가는 역할이 정리한다.
- 콘솔 API가 없는 역할에는 컨트롤러를 만들지 않는다. 접근 규칙으로만 막으면 규칙을 잘못 고쳤을 때 실행기에서 승인할 수 있게 된다. 로그인과 로그아웃(`/api/session`)을 받는 Spring Security 필터는 모든 역할에 남는다. 다른 역할은 콘솔 계정이 있으면 시작하지 않으므로 로그인할 수 없다. `/actuator`는 모든 역할이 연다. 헬스 체크에 쓴다.

## 맞지 않는 설정

역할에 맞지 않는 설정이 있거나 꼭 필요한 설정이 없으면 시작하지 않는다. DB에 붙기 전에 멈춘다.

| 설정                                 | `control-plane` | `log-collector` | `waf-executor` | `vulnerability-collector` |
| ------------------------------------ | --------------- | --------------- | -------------- | ------------------------- |
| `defenseloop.analysis.agent.url`     | 있어도 됨       | 거절            | 거절           | 거절                      |
| `defenseloop.analysis.rules.enabled` | 있어도 됨       | 거절            | 거절           | 거절                      |
| `defenseloop.auth.accounts`          | 있어도 됨       | 거절            | 거절           | 거절                      |
| `defenseloop.detection.enabled`      | 거절            | 필요            | 거절           | 거절                      |
| `defenseloop.waflog.*`               | 거절            | 필요            | 필요           | 거절                      |
| `defenseloop.execution.*`            | 거절            | 거절            | 필요           | 거절                      |
| `defenseloop.collector.enabled`      | 거절            | 거절            | 거절           | 필요                      |

- `defenseloop.execution.*`처럼 별표가 붙은 것과 `defenseloop.auth.accounts`는 아래에 값이 하나라도 있으면 있는 것으로 본다. 어댑터를 켜는 값(`asset-id`) 없이 토큰만 들어가도 거절한다. control-plane이 실행기의 토큰을 갖지 않게 하려는 것이다.
- "필요"는 반대로 어댑터를 켜는 값이 있어야 한다. `defenseloop.execution.*`이면 `coraza.asset-id`나 `aws-waf.asset-id`다. 토큰만 있으면 실행기가 아무 작업도 가져가지 않은 채 떠 있게 된다.
- 실행기에는 바꿀 WAF의 `defenseloop.response.normal-request-rules.<자산 ID>`도 필요하다. 없으면 [바꿀 규칙 정하기](rule-planning.md)의 기준이 없어 시작하지 않는다. 이 검사는 역할과 상관없이 한다.
- control-plane은 분석 설정(`agent.url`, `rules.enabled`)이 둘 다 없어도 시작한다. 콘솔은 쓸 수 있고, 사건은 `TRIAGED`에서 멈춘다.
- 켜고 끄는 값은 `false`면 없는 것으로 본다.
- 역할 이름이 조금이라도 다르면(`WAF_EXECUTOR` 등) 시작하지 않는다. 그대로 두면 작업자가 하나도 없는 프로세스가 조용히 떠 있게 된다.
- 역할 프로필은 하나만 켠다. 둘을 켜면 뒤에 적은 역할 하나로 뜨거나, 앞 역할의 설정 때문에 시작하지 않는다. 두 역할을 함께 하지는 않는다.

## 역할 없이 띄우기

`defenseloop.role`이 없으면 지금까지처럼 프로세스 하나가 모든 일을 한다. `just control-plane-run`, `just control-plane-run-kind`, `just control-plane-run-aws`와 테스트가 이렇게 쓴다. 남겨 둔 이유는 두 가지다.

- 이 PC에서 화면이나 규칙을 고치며 볼 때 프로세스 셋을 띄울 메모리와 절차가 아깝다.
- 탐지부터 재검증까지를 한 번에 보는 테스트(`RuleAnalysisFlowTest` 등)가 메모리 안의 WAF 하나를 함께 쓴다.

대신 Kubernetes에서는 역할이 없으면 시작하지 않는다. 역할을 빠뜨린 Pod 하나가 콘솔 API와 정책 변경을 함께 하게 되는 일을 막는다. Kubernetes인지는 Spring Boot가 환경 변수로 알아낸다. `KUBERNETES_SERVICE_HOST`와 `KUBERNETES_SERVICE_PORT`가 있거나, 이름이 `_SERVICE_HOST`와 `_SERVICE_PORT`로 끝나는 짝이 있을 때다. `spring.main.cloud-platform=none`을 주면 이 검사가 꺼진다.

Kubernetes 밖에서는 프로필 이름을 틀리게 적어도(`waf_executor` 등) 막지 못한다. 역할이 비어 있어 프로세스 하나가 모든 일을 한다.

`local`, `kind`, `aws` 프로필은 역할 없이 띄울 때 쓴다. 콘솔 계정이나 실행기 설정이 함께 들어 있어 역할과 켜면 대부분 시작하지 않는다. 역할로 띄울 때는 필요한 설정만 따로 준다.

## 확인한 것

- [`RoleConfigurationTest`](../../services/control-plane/src/test/java/io/github/gumwoo/defenseloop/RoleConfigurationTest.java): 위 표의 거절과 필요, 틀린 역할 이름, 환경 변수로 들어온 다른 역할의 토큰, 토큰만 있는 실행기, Kubernetes에서 역할이 없을 때.
- [`RoleStartupTest`](../../services/control-plane/src/test/java/io/github/gumwoo/defenseloop/RoleStartupTest.java): 역할마다 앱 전체를 띄우고 모든 종류의 작업을 넣는다. 취약점 수집기는 인터넷에 나가는 부분을 빼고 띄운다. 자기 종류만 가져가고 나머지는 새 작업도, 최대 시도를 다 쓴 작업도 그대로 두는지 본다. 콘솔 API의 경로가 control-plane에만 있는지, control-plane이 첫 작업(`PLAN`, `APPLY`)을 넣는지도 본다. WAF와 에이전트에는 닿지 않는다.

## 아직 하지 않은 것

- 역할마다 DB 계정을 나누는 일. 지금은 어느 역할로 띄워도 같은 계정을 쓴다.
- 스키마를 소유 계정으로만 올리는 일. 지금은 어느 역할이든 뜰 때 마이그레이션을 돌린다.
- 컨테이너 이미지와 역할별 매니페스트.
