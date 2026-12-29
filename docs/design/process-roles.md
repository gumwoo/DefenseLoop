# 역할별로 나눠 띄우기

control-plane 앱 하나를 설정(프로필)만 바꿔 control-plane, 로그 수집기, WAF 실행기, 네트워크 정책 실행기, 취약점 수집기로 따로 띄우는 규칙이다. 나눈 이유는 [기술 선택 근거](../planning/DefenseLoop_기술선택_근거.md) 2-9절에, 역할마다 갖는 권한은 [기획서](../planning/DefenseLoop_프로젝트_기획서_v0.4.md) 4절에 있다.

- 역할은 `defenseloop.role`이 정한다. 역할 이름과 같은 프로필([`application-waf-executor.yaml`](../../services/control-plane/src/main/resources/application-waf-executor.yaml) 등)을 켜면 이 값이 들어간다.
- 맞지 않는 설정을 막는 것은 [`RoleConfiguration`](../../services/control-plane/src/main/java/io/github/gumwoo/defenseloop/RoleConfiguration.java)이다.

## 역할마다 하는 일

| 역할(`defenseloop.role`)  | 하는 일                                                                                                                                 | 가져가는 작업                                                                               | 콘솔 API |
| ------------------------- | --------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------- | -------- |
| `control-plane`           | 콘솔 API, 승인, 분석(에이전트를 부르거나 [정해 둔 규칙](rule-analysis.md)으로), 대응 작업 등록                                          | `ANALYZE`                                                                                   | 연다     |
| `log-collector`           | WAF 로그를 읽어 [사건 만들기](waf-incident.md)와 [대량 조회 세기](lookup-incident.md), 통신을 시험해 [사건 만들기](network-incident.md) | 없음                                                                                        | 없음     |
| `vulnerability-collector` | [취약점 정보](vulnerability-collector.md)를 인터넷에서 받기. 로컬 기본 구성에는 띄우지 않는다                                           | 없음                                                                                        | 없음     |
| `waf-executor`            | [바꿀 규칙 정하기, 적용, 재검증, 되돌리기](response-worker.md)                                                                          | `PLAN`, `APPLY`, `BASELINE`, `CHANGE_POLICY`, `CONFIRM_PROPAGATION`, `REVERIFY`, `ROLLBACK` | 없음     |
| `network-policy-executor` | [남길 출발지 정하기, 적용, 재검증, 되돌리기](network-policy-response.md)                                                                | WAF 실행기의 일곱 가지 앞에 `NETWORK_`를 붙인 것                                            | 없음     |

- 첫 작업(`PLAN`, `APPLY`)을 넣는 것은 control-plane이다. 대상 자산이 네임스페이스면 `NETWORK_`를 붙인 이름으로 넣는다. 대응안 저장과 승인이 작업 등록과 한 트랜잭션이라 나눌 수 없다. 그래서 넣는 쪽([`ResponseJobs`](../../services/control-plane/src/main/java/io/github/gumwoo/defenseloop/response/ResponseJobs.java))과 처리하는 쪽([`ResponseWorker`](../../services/control-plane/src/main/java/io/github/gumwoo/defenseloop/response/ResponseWorker.java))을 나눴다. 그 뒤의 작업은 실행기가 앞 작업을 끝내면서 넣는다.
- 최대 시도를 다 쓴 작업도 그 종류를 가져가는 역할이 정리한다.
- 콘솔 API가 없는 역할에는 컨트롤러를 만들지 않는다. 접근 규칙으로만 막으면 규칙을 잘못 고쳤을 때 실행기에서 승인할 수 있게 된다. 로그인과 로그아웃(`/api/session`)을 받는 Spring Security 필터는 모든 역할에 남는다. 다른 역할은 콘솔 계정이 있으면 시작하지 않으므로 로그인할 수 없다. `/actuator`는 모든 역할이 연다. 헬스 체크에 쓴다.

## 맞지 않는 설정

역할에 맞지 않는 설정이 있거나 꼭 필요한 설정이 없으면 시작하지 않는다. DB에 붙기 전에 멈춘다.

| 설정                                 | `control-plane` | `log-collector` | `waf-executor` | `network-policy-executor` | `vulnerability-collector` |
| ------------------------------------ | --------------- | --------------- | -------------- | ------------------------- | ------------------------- |
| `defenseloop.analysis.agent.url`     | 있어도 됨       | 거절            | 거절           | 거절                      | 거절                      |
| `defenseloop.analysis.rules.enabled` | 있어도 됨       | 거절            | 거절           | 거절                      | 거절                      |
| `defenseloop.auth.accounts`          | 있어도 됨       | 거절            | 거절           | 거절                      | 거절                      |
| `defenseloop.detection.enabled`      | 거절            | 필요            | 거절           | 거절                      | 거절                      |
| `defenseloop.waflog.*`               | 거절            | 필요            | 필요           | 거절                      | 거절                      |
| `defenseloop.execution.*`            | 거절            | 거절            | 필요           | 거절                      | 거절                      |
| `defenseloop.network-policy.*`       | 거절            | 거절            | 거절           | 필요                      | 거절                      |
| `defenseloop.collector.enabled`      | 거절            | 거절            | 거절           | 거절                      | 필요                      |
| `defenseloop.connectivity.*`         | 거절            | 있어도 됨       | 거절           | 필요                      | 거절                      |

- `defenseloop.execution.*`처럼 별표가 붙은 것과 `defenseloop.auth.accounts`는 아래에 값이 하나라도 있으면 있는 것으로 본다. 어댑터를 켜는 값(`asset-id`) 없이 토큰만 들어가도 거절한다. control-plane이 실행기의 토큰을 갖지 않게 하려는 것이다.
- "필요"는 반대로 어댑터를 켜는 값이 있어야 한다. `defenseloop.execution.*`이면 `coraza.asset-id`나 `aws-waf.asset-id`다. 토큰만 있으면 실행기가 아무 작업도 가져가지 않은 채 떠 있게 된다.
- 로그 수집기의 `defenseloop.connectivity.*`은 없어도 되지만, 프로브 주소만 있고 켜는 값(`asset-id`)이 없으면 시작하지 않는다. 그대로 뜨면 통신을 시험하지 않는다는 것을 아무도 모른다.
- 네트워크 정책 실행기는 통신을 직접 시험해 판정하므로 `defenseloop.connectivity.*`도 필요하다. 두 설정의 `asset-id`가 다르면 시작하지 않는다.
- WAF 실행기에는 바꿀 WAF의 `defenseloop.response.normal-request-rules.<자산 ID>`도 필요하다. 없으면 [바꿀 규칙 정하기](rule-planning.md)의 기준이 없어 시작하지 않는다. 이 검사는 역할과 상관없이 한다.
- control-plane은 분석 설정(`agent.url`, `rules.enabled`)이 둘 다 없어도 시작한다. 콘솔은 쓸 수 있고, 사건은 `TRIAGED`에서 멈춘다.
- 켜고 끄는 값은 `false`면 없는 것으로 본다.
- 역할 이름이 조금이라도 다르면(`WAF_EXECUTOR` 등) 시작하지 않는다. 그대로 두면 작업자가 하나도 없는 프로세스가 조용히 떠 있게 된다.
- 역할 프로필은 하나만 켠다. 둘을 켜면 뒤에 적은 역할 하나로 뜨거나, 앞 역할의 설정 때문에 시작하지 않는다. 두 역할을 함께 하지는 않는다.

## DB 계정

역할마다 DB 계정이 다르다. 계정과 권한은 [`V15__database_roles.sql`](../../services/control-plane/src/main/resources/db/migration/V15__database_roles.sql)이 만들고(네트워크 정책 실행기의 것은 [`V17__network_policy_response.sql`](../../services/control-plane/src/main/resources/db/migration/V17__network_policy_response.sql)), 그 뒤에 생긴 테이블의 권한은 그 테이블을 만드는 마이그레이션이 준다. 여기에 적지 않은 테이블은 읽지도 못한다. 표에는 업무 테이블만 적었다. control-plane 이미지를 쓰는 다섯 계정은 `flyway_schema_history`와 `event_publication`도 읽는다.

| 계정(`defenseloop_` 뒤)   | 읽기                                                                                                                        | 넣기                                                                                                                       | 고치기                                                                            |
| ------------------------- | --------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------- |
| `control_plane`           | 자산의 ID·이름·종류, 사건, 분석 결과, 근거, 작업, 감사 로그, 바꿀 규칙과 출발지, 기준을 넘은 IP                             | 분석 결과, 사건에 붙는 근거, 작업, 모델 호출, 감사 로그                                                                    | 사건의 상태와 대응안, 작업의 상태                                                 |
| `log_collector`           | 자산의 ID, 사건, WAF 로그와 읽은 위치, WAF 로그·연결 시험·대량 조회 근거, 조회를 센 기록과 기준을 넘은 IP, 재검증의 시험 ID | 사건, WAF 로그, WAF 로그·연결 시험·대량 조회 근거, 연결 시험의 결과, 조회를 센 기록과 기준을 넘은 IP, 읽은 위치, 감사 로그 | 사건의 상태, 로그가 속한 사건, 로그의 조회 값, 읽은 위치, 조회를 센 기록, 요청 수 |
| `waf_executor`            | 사건, 분석 결과, WAF 로그, WAF 로그 근거, 작업, 변경 기록, 재검증                                                           | 분석 결과, WAF 로그, 작업, 변경 기록, 재검증, 감사 로그                                                                    | 사건의 상태와 대응안, 작업의 상태, 재검증 요청의 응답                             |
| `network_policy_executor` | 사건, 분석 결과, 작업, 변경 기록, 연결 시험의 결과와 사건의 목적지                                                          | 분석 결과, 작업, 변경 기록, 연결 시험의 결과, 감사 로그                                                                    | 사건의 상태와 대응안, 작업의 상태                                                 |
| `agent`                   | 근거 문서                                                                                                                   | 없음                                                                                                                       | 없음                                                                              |
| `knowledge_indexer`       | 근거 문서                                                                                                                   | 근거 문서                                                                                                                  | 색인                                                                              |
| `vulnerability_collector` | 취약점 근거와 수집 기록                                                                                                     | 취약점 근거와 수집 기록                                                                                                    | 수집 기록                                                                         |

- 감사 로그를 고치거나 지우는 권한은 어느 계정에도 없다. 지우기(`DELETE`, `TRUNCATE`)는 어느 테이블에도 주지 않았다.
- 감사 로그에 넣을 때도 번호와 시각은 DB만 적는다. 번호까지 넣을 수 있으면 앞으로 쓸 번호를 미리 채워, 다른 역할의 감사 기록과 같은 트랜잭션에 있는 사건 전이까지 실패하게 할 수 있다. 로그 수집기와 실행기가 함께 넣는 `waf_event`도 같은 이유로 번호를 넣지 못한다.
- 감사 로그의 `actor`는 앱이 적는 값이라 뚫린 역할이 사람이 승인한 것처럼 꾸밀 수 있다. 그래서 쓴 계정을 DB가 `db_account`에 적는다. 역할을 나눠 띄운 뒤의 승인 기록인데 `defenseloop_control_plane`이 아니면 꾸민 것이다.
- 고치는 권한은 열마다 준다. 로그 수집기는 사건의 상태는 옮겨도 대응안(`analysis_result_id`)은 바꾸지 못하고, 어느 역할도 사건의 대상 자산을 바꾸지 못한다.
- `evidence`에는 WAF 로그, 연결 시험의 결과, [대량 조회](lookup-incident.md)의 요약, 취약점 정보, 근거 문서가 함께 있어 행으로도 나눴다(row-level security). 에이전트와 색인 계정에는 `KNOWLEDGE`만 보이고, 색인 계정은 WAF 로그라고 적은 근거를 넣지 못한다. 넣을 때는 ID의 앞부분(`ev-waf-`, `ev-net-`, `ev-lookup-`, `ev-doc-`, `ev-kev-` 등)도 종류와 맞아야 한다. 다른 종류가 쓸 ID를 먼저 차지하면 로그 수집기가 로그를 붙이지 못해 사건이 멈춘다. 테이블을 나누지 않은 것은 `incident_evidence`가 근거 ID 하나로 모두 가리키기 때문이다.
- `job`도 행으로 나눴다. control-plane은 모두, 실행기 둘은 자기가 처리하는 종류만 읽고 넣고 고친다. 나누지 않으면 뚫린 실행기 하나가 승인받지 않은 사건을 `APPROVED`로 바꾸고 작업을 넣어 다른 실행기에게 적용하게 할 수 있다. 실행기는 사건의 상태만 보기 때문이다. 넣을 때는 `idempotency_key`의 앞부분도 종류와 맞아야 한다. 다른 실행기의 키를 먼저 차지하면 승인해도 작업이 들어가지 않는다.
- 마이그레이션은 계정만 만들고 로그인은 막아 둔다(`NOLOGIN`). 로그인과 비밀번호는 저장소 밖에서 준다. 같은 이름의 계정이 이미 있으면 그대로 쓰되, 관리 권한(`SUPERUSER`, `BYPASSRLS`, `CREATEROLE`, `CREATEDB`, `REPLICATION`)이 있거나, 다른 계정의 권한을 물려받거나, 이 DB에서 이미 받은 권한이 있으면 멈춘다.
- `event_publication`에는 읽기만 준다. 지금 코드는 여기에 쓰지 않지만, 앱을 끌 때 Spring Modulith가 끝나지 않은 이벤트를 찾아본다. 이 표에 남는 이벤트를 쓰기 시작하면 권한도 더해야 한다.

### 스키마는 누가 올리는가

테이블을 소유한 계정으로 [`MigrateDatabase`](../../services/control-plane/src/main/java/io/github/gumwoo/defenseloop/MigrateDatabase.java)를 따로 돌린다. 소유자는 위 권한과 행 정책에 걸리지 않으므로 앱에는 주지 않는다. 계정을 만들려면 소유 계정에 `CREATEROLE`이 있어야 한다. 줄 수 없으면 일곱 계정을 관리자가 먼저 만들어 둔다. 소유 계정이 슈퍼유저가 아니면 `vector` 확장도 먼저 만들어 둔다([근거 문서 검색](evidence-search.md)).

스키마를 올릴 때는 앱의 연결 풀을 쓰지 않고 연결을 따로 맺는다. 풀의 연결에는 [시간 제한](job-recovery.md#db와의-통신이-끊겼을-때)이 있어, 오래 걸리는 마이그레이션이 도중에 끊길 수 있다.

역할이 있는 앱은 먼저 자기 역할의 계정으로 붙었는지 본다. 소유 계정이나 다른 역할의 계정이면 시작하지 않는다. `SET ROLE`로 바꾼 것은 되돌릴 수 있으므로 로그인한 계정을 본다. `spring.flyway.enabled=false`를 주면 이 확인도 함께 빠지므로 쓰지 않는다. 에이전트와 문서 색인은 이 확인을 하지 않고 `DATABASE_URL`에 적힌 계정을 그대로 쓴다. 스키마는 올리지 않고, 자기가 아는 버전까지 올라와 있는지만 본다. 아직이면 1초마다 다시 보며 2분(`defenseloop.schema-wait`)까지 기다리고, 그래도 아니면 시작하지 않는다. 다른 역할이 먼저 떠도 몇 초 늦은 정도로는 Pod가 재시작하지 않게 하려는 것이다. 계정이 아직 없거나 비밀번호가 틀리면 기다리지 않고 멈춘다. 계정에 버전을 읽을 권한을 주는 V15가 올라가기 전에 떠도 그렇다. 이때는 Pod가 다시 시작하면 풀린다.

역할이 없으면 지금까지처럼 앱이 뜰 때 스키마를 올린다. 그 계정도 V15와 V17에서 위의 `CREATEROLE`이 필요하다.

## 역할 없이 띄우기

`defenseloop.role`이 없으면 지금까지처럼 프로세스 하나가 모든 일을 한다. `just control-plane-run`, `just control-plane-run-kind`, `just control-plane-run-aws`와 테스트가 이렇게 쓴다. 남겨 둔 이유는 두 가지다.

- 이 PC에서 화면이나 규칙을 고치며 볼 때 프로세스 셋을 띄울 메모리와 절차가 아깝다.
- 탐지부터 재검증까지를 한 번에 보는 테스트(`RuleAnalysisFlowTest` 등)가 메모리 안의 WAF 하나를 함께 쓴다.

대신 Kubernetes에서는 역할이 없으면 시작하지 않는다. 역할을 빠뜨린 Pod 하나가 콘솔 API와 정책 변경을 함께 하게 되는 일을 막는다. Kubernetes인지는 Spring Boot가 환경 변수로 알아낸다. `KUBERNETES_SERVICE_HOST`와 `KUBERNETES_SERVICE_PORT`가 있거나, 이름이 `_SERVICE_HOST`와 `_SERVICE_PORT`로 끝나는 짝이 있을 때다. `spring.main.cloud-platform=none`을 주면 이 검사가 꺼진다.

Kubernetes 밖에서는 프로필 이름을 틀리게 적어도(`waf_executor` 등) 막지 못한다. 역할이 비어 있어 프로세스 하나가 모든 일을 한다.

`local`, `kind`, `aws` 프로필은 역할 없이 띄울 때 쓴다. 콘솔 계정이나 실행기 설정이 함께 들어 있어 역할과 켜면 대부분 시작하지 않는다. 역할로 띄울 때는 필요한 설정만 따로 준다. `flood`는 [로그 폭주 시험](../../experiments/run-log-flood-local/README.md)에서만 켠다.

## kind에 띄우기

매니페스트는 [`deploy/overlays/local/roles`](../../deploy/overlays/local/roles)에 있다. 취약점 수집기는 띄우지 않는다. 네트워크 정책 실행기는 시험용 서비스와 함께 [`deploy/overlays/local/shop`](../../deploy/overlays/local/shop)에 있고 따로 띄운다. 시험용 kind에 올려 봤고([결과](../../experiments/run-kind-network-policy/README.md#결과)), 평소의 kind에는 아직 올리지 않았다.

1. `just local-up`: Juice Shop, Coraza, PostgreSQL.
2. `just images`: 이미지 두 개를 이 PC에 만든다. 올리지 않는다.
3. `just local-roles`: 역할마다 Pod를 띄운다. 콘솔 계정의 해시는 `.env`에서 읽는다([로그인](console-login.md)). 정해 둔 규칙으로 분석하며, 에이전트에게 물으려면 `just local-roles agent`로 띄운다.
4. 내부 통신 정책까지 보려면 `just local-shop`: 시험용 서비스 셋(`shop`)과 네트워크 정책 실행기를 띄우고, 로그 수집기가 그 통신을 시험하게 한다. 되돌리려면 `just local-shop-down`.
5. `just local-roles-check`: 떠 있는 Pod의 계정, 권한, 통신이 아래 표대로인지 본다. 네트워크 정책 실행기는 띄웠을 때만 본다. 색인(`knowledge-index`)은 보지 않는다.
6. `just local-console`: 콘솔을 <http://127.0.0.2:8080>에 연다.

띄운 Pod는 계속 떠 있다. 그동안 `just control-plane-run-kind`를 돌리지 않는다. 둘이 같은 Coraza를 읽지만 DB가 달라, 한쪽이 재검증으로 보낸 공격 요청을 다른 쪽이 새 공격으로 보고 사건을 만든다.

`kubectl --context kind-defenseloop delete -k deploy/overlays/local/roles`로 Pod와 통신 정책을 지운다. `just local-shop`을 띄웠으면 `just local-shop-down`을 먼저 돌린다. 순서를 바꾸면 `just local-shop-down`이 지울 것은 지우지만, 다시 띄울 로그 수집기를 찾지 못해 실패로 끝난다. 주소를 채워 넣은 정책 다섯(`host-egress.yaml`), DB의 데이터, 비밀번호는 남는다. `just local-roles`로 다시 띄울 수 있다. 바꾼 Coraza 정책은 `just local-policy-reset`으로 되돌린다.

| Pod                       | 서비스 계정               | Kubernetes에서 할 수 있는 일                                                                                                   | DB 계정                   | 나갈 수 있는 곳(PostgreSQL과 DNS 말고)                   |
| ------------------------- | ------------------------- | ------------------------------------------------------------------------------------------------------------------------------ | ------------------------- | -------------------------------------------------------- |
| `control-plane`           | `control-plane`           | 없음                                                                                                                           | `control_plane`           | 에이전트                                                 |
| `log-collector`           | `waf-log-reader`          | `lab`의 Pod 목록과 로그 읽기                                                                                                   | `log_collector`           | API 서버, `shop`의 프로브(`just local-shop`을 돌렸을 때) |
| `waf-executor`            | `waf-executor`            | 정책 ConfigMap 하나 읽기와 고치기, `lab`의 Pod 목록과 로그 읽기                                                                | `waf_executor`            | API 서버, Coraza                                         |
| `network-policy-executor` | `network-policy-executor` | `shop`의 들어오는 정책 둘 읽기와 고치기. 내용은 [승인 정책](network-policy-response.md#실행기가-뚫려도-할-수-없는-일)이 가린다 | `network_policy_executor` | API 서버, `shop`의 프로브                                |
| `agent`                   | `agent`                   | 없음                                                                                                                           | `agent`                   | 이 PC의 임베딩 서버와 모델 서버                          |
| `knowledge-index`         | `agent`                   | 없음                                                                                                                           | `knowledge_indexer`       | 이 PC의 임베딩 서버                                      |

- 실행기에도 로그를 읽는 권한이 있다. 재검증이 WAF 로그로 판정하는데 Pod 하나에는 서비스 계정을 하나만 붙일 수 있다. 로그 수집기는 정책을 고치지 못한다.
- 역할별 Pod 가운데 Kubernetes 권한이 없는 것에는 토큰도 붙이지 않는다. 토큰을 쓰는 세 역할은 Pod에 붙은 토큰 파일을 부를 때마다 다시 읽는다. kubelet이 만료 전에 새 토큰으로 바꾼다.
- 소유 계정의 비밀번호는 PostgreSQL Pod와 control-plane Pod의 초기화 컨테이너에만 있다. 초기화 컨테이너가 이 계정으로 `MigrateDatabase`를 돌린다. 나머지 비밀번호는 `just local-roles`가 처음 한 번 만들어 역할마다 다른 Secret에 넣고, Pod에는 자기 것만 준다.
- WAF 로그의 [계정 번호를 해시하는 키](account-access-incident.md#2-계정-번호는-비밀-키를-넣은-해시hmac-sha256로만-남긴다)도 처음 한 번 만든다. 로그 수집기와 WAF 실행기가 같은 로그를 저장하므로 이것만 Secret 하나(`waf-log-account`)를 함께 쓴다.
- 에이전트에는 인증이 없다. 그래서 control-plane에서 온 연결만 받는다.
- 이 PC와 API 서버의 주소는 띄울 때 알아내 정책에 채운다. NetworkPolicy에는 이름을 쓸 수 없고, 주소는 PC마다 다르다. kind 노드의 주소가 바뀌면 `just local-roles`를 다시 돌린다. 이 PC의 주소는 `host.docker.internal`이라 Docker Desktop에서만 된다.
- 모델 서버는 포트 11435, 임베딩 서버는 11434다. 둘을 나눈 까닭과 띄우는 방법은 [실험 기록](../../experiments/run-agent-v1-local/README.md)에 있다.
- 에이전트에게 물으려면 `just local-knowledge-index`로 근거 문서를 먼저 색인한다. 문서를 바꿨을 때도 돌린다. 색인이 비어 있으면 에이전트가 답하지 못하고(`SEARCH_FAILED`) 사건은 규칙으로 분석한다.
- 컨테이너는 이름 없는 사용자(10001)로 돌고 루트 파일 시스템은 읽기 전용이다. control-plane 이미지는 `/tmp`에만 쓴다.

## EKS에 띄우기

[`deploy/overlays/aws/roles`](../../deploy/overlays/aws/roles/kustomization.yaml)는 kind의 매니페스트를 그대로 가져와 아래만 바꾼다. 아직 띄워 보지 않았다. 순서는 [eks-stack](../../infra/terraform/eks-stack/README.md#만들기)에 있다.

- 이미지는 GHCR에서 digest로 받는다.
- 로그 수집기와 WAF 실행기는 Kubernetes API 대신 AWS를 부른다. 권한은 서비스 계정 `log-collector`와 `waf-executor`에 붙인 Pod Identity가 준다. 토큰은 붙이지 않는다.
- 실행기 둘은 노드마다 하나씩 두 개를 띄운다.
- DB는 RDS다. Service `postgres`가 RDS의 주소를 가리켜서 앱의 설정은 같다. 앱은 연결을 암호화하라고 따로 적지 않는다. RDS PostgreSQL 15부터는 서버가 평문 연결을 거절하고([문서](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/PostgreSQL.Concepts.General.SSL.html)), JDBC와 psycopg의 기본값(`prefer`)이 TLS로 붙는다. 서버의 인증서가 맞는지는 확인하지 않는다.
- 에이전트는 클러스터 안의 Model Gateway와 임베딩 서버를 부른다.
- 네임스페이스 정책 위에 ClusterNetworkPolicy를 한 겹 더 둔다.

## 확인한 것

- [`RoleConfigurationTest`](../../services/control-plane/src/test/java/io/github/gumwoo/defenseloop/RoleConfigurationTest.java): 위 표의 거절과 필요, 틀린 역할 이름, 환경 변수로 들어온 다른 역할의 토큰, 토큰만 있는 실행기, Kubernetes에서 역할이 없을 때.
- [`RoleStartupTest`](../../services/control-plane/src/test/java/io/github/gumwoo/defenseloop/RoleStartupTest.java): 역할마다 자기 DB 계정으로 앱 전체를 띄우고 모든 종류의 작업을 넣는다. 취약점 수집기는 인터넷에 나가는 부분을 빼고 띄운다. 자기 종류만 가져가고 나머지는 새 작업도, 최대 시도를 다 쓴 작업도 그대로 두는지 본다. 콘솔 API의 경로가 control-plane에만 있는지, control-plane이 첫 작업(`PLAN`, `APPLY`)을 넣는지도 본다. WAF와 에이전트에는 닿지 않는다.
- [`DatabaseRolesTest`](../../services/control-plane/src/test/java/io/github/gumwoo/defenseloop/DatabaseRolesTest.java): 계정마다 직접 붙어, 주지 않은 일을 DB가 권한 오류(42501)로 거절하는지 본다. 테이블과 열에 준 권한 전체를 목록과 대조하므로, 권한을 더하거나 빼면 여기서 드러난다. 테이블 전체에 준 권한은 새 열에도 미치는데, 그것은 드러나지 않는다. 다른 종류의 근거를 꾸며 넣는 것, 다른 계정으로 뜨는 것, 스키마가 늦게 올라올 때도 본다.
- [`RoleFlowTest`](../../services/control-plane/src/test/java/io/github/gumwoo/defenseloop/RoleFlowTest.java): 역할마다 앱을 따로 띄우고(WAF 실행기는 둘) 각자의 계정만 준 채로, WAF 로그에서 사건을 만들고 규칙으로 분석하고 승인을 받아 정책을 바꾸고 되돌릴 때까지 돌린다. 콘솔의 조회, 실시간 이벤트, 반려, 닫기도 거친다. 허용하지 않은 통신을 찾아 승인을 받아 네트워크 정책을 고치고, 필수 통신이 끊기면 되돌리는 것도 본다. WAF 실행기 하나와 DB 사이의 통신을 끊고 다른 하나가 이어받는지도 본다. Kubernetes API, WAF, 프로브는 테스트 안의 대역이다.
- [`AgentAnalysisWorkerTest`](../../services/control-plane/src/test/java/io/github/gumwoo/defenseloop/analysis/AgentAnalysisWorkerTest.java), [`VulnerabilityCollectorTest`](../../services/control-plane/src/test/java/io/github/gumwoo/defenseloop/collector/VulnerabilityCollectorTest.java), [`test_search.py`](../../services/agent/tests/test_search.py): 에이전트에게 분석을 맡기는 일, 취약점 수집, 문서 색인과 검색을 그 역할의 권한만으로 돌린다. 모델과 취약점 소스는 대역이다.
- kind(2026-12-24~25, 개인 PC, [원자료](../../experiments/run-local-roles/README.md))에서 역할별 Pod를 띄워 본 것:
  - `just local-roles-check`의 60개가 모두 통과했다. 역할마다 서비스 계정과 DB 계정이 다르고, 정책은 WAF 실행기만 고칠 수 있고, 막은 통신은 막혔다.
  - SQL 인젝션 요청으로 시작한 사건이 규칙 분석, 승인, 정책 변경, 재검증을 거쳐 `RESOLVED`가 됐다. 감사 로그의 DB 계정이 단계마다 그 역할의 것이었다. 재검증에서 정상 요청 194건은 모두 통과했고, 공격 요청 48건 가운데 WAF가 막은 것은 0건에서 6건이 됐다. 승인은 같은 이미지로 따로 띄운 임시 Pod에서 API로 했다.
  - `just local-roles agent`로 바꾸고 보낸 XSS 요청은 에이전트 Pod가 이 PC의 모델(`defenseloop-qwen3-4b`)을 불러 분석했다. 떠 있는 Pod의 콘솔에서 이 대응안을 승인하니 정책이 바뀌고 재검증을 거쳐 `RESOLVED`가 됐다. 대응안을 만든 뒤 정책이 바뀌어 있어, 첫 승인은 적용하지 않고 [규칙을 다시 정해](rule-planning.md) 한 번 더 승인받았다([기록](../../experiments/run-local-roles/README.md#모델의-대응안을-승인해-끝까지-보내기)). 모델 서버를 껐을 때는 세 번 물은 뒤 규칙으로 분석했다.
  - 네임스페이스 정책을 일부러 다 연 채로 ClusterNetworkPolicy(Admin tier)를 넣으니, 에이전트에서 인터넷, AWS API, WAF 실행기, API 서버로 가는 연결이 막혔다([권한 차단 시험](../../experiments/run-kind-isolation/README.md)). 시험할 때만 넣었고 평소의 kind에는 없다.
  - 속은 모델의 답을 직접 넣었을 때 정책과, 전후를 견준 Kubernetes 리소스 296개는 바뀌지 않았다. 허용 밖의 답은 control-plane의 검증기가, 방어를 낮추는 답은 WAF 실행기가 바꿀 규칙을 정할 때 거절했다([프롬프트 인젝션 시험](../../experiments/run-kind-prompt-injection/README.md)).
  - 로그 수집기를 시험용 DB에 붙여 가짜 CloudWatch 로그를 초당 200건씩 10분 읽히니 12만 건이 모두 들어왔다([로그 폭주 시험](../../experiments/run-kind-log-flood/README.md)).
  - 노드가 셋인 시험용 kind에서 실행기를 노드마다 하나씩 띄우고, 정책을 쓴 직후 실행기와 노드를 죽였다. 약 30초 뒤 다른 노드의 실행기가 이어받았고 적용과 되돌리기는 한 번씩만 일어났다. 결과를 커밋하는 중에 노드의 통신만 끊겼을 때는 이어받지 못했다([장애 복구 시험](../../experiments/run-kind-failover/README.md)). 그 뒤 앱에 DB 시간 제한을 넣었다([TS-007](../troubleshooting/TS-007-db-cut-leaves-lock-and-stuck-worker.md)). 두 제한이 앱의 기본 설정으로 걸리는 것은 kind에서 봤지만([DB의 답을 늦춘 시험](../../experiments/run-kind-network-policy/README.md#결과)), 통신을 끊는 시험은 다시 하지 않았다. 평소의 kind에는 노드와 실행기가 하나씩이다.
  - 모델 서버를 켜지 않고 사건 여섯 건을 만들었다. 모두 모델 호출이 세 번 실패한 뒤 규칙이 분석해 승인 대기까지 갔다(같은 시험).
  - 토큰이 바뀐 뒤에도 로그 수집기가 계속 읽었다(원자료 없음). API 서버가 옛 토큰도 1년까지 받아 주므로, 새 토큰을 썼다는 증거는 단위 테스트뿐이다.

## 한계

- 사건의 상태를 옮기는 권한은 control-plane, 로그 수집기, 실행기에 모두 있고, DB는 어느 상태로 옮기는지까지 보지 않는다. 실행기가 뚫리면 승인하지 않은 사건을 승인된 것으로 바꿀 수 있다. 그 기록은 감사 로그에 남기지 않을 수도 있다. 남긴다면 `db_account`로 드러난다.
- 로그 수집기와 실행기는 WAF 로그를 함께 쓴다. 재검증은 실행기가 보낸 시험 ID로 로그를 찾아 판정하고, 누가 넣은 로그인지는 보지 않는다. 그래서 로그 수집기가 뚫리면 꾸민 로그를 먼저 넣어, 되돌려야 할 변경을 통과한 것으로 만들 수 있다.
- control-plane은 모든 종류의 작업을 넣고 상태를 바꿀 수 있다. 승인을 받는 역할이라 좁히지 않았다. 실행기 둘은 작업을 나눴지만 사건과 변경 기록(`policy_revision`, `policy_write_intent`)은 함께 쓴다. 뚫린 실행기는 다른 대상의 사건을 옮겨 처리를 멈추게 하거나, 의도 기록에 꾸민 행을 넣어 다른 실행기가 쓰지 않은 변경을 쓴 것으로 기록하게 할 수 있다.
- 권한을 좁혀도 뚫린 역할이 일을 멈추게 하는 것은 막지 못한다. 어느 계정이든 advisory lock을 붙들어 사건 만들기를 세우거나, 트랜잭션을 오래 열어 두어 실시간 이벤트를 늦출 수 있다. 열린 트랜잭션을 20초 뒤 닫는 설정은 앱이 연결할 때 스스로 거는 것이라, 뚫린 역할은 걸지 않으면 그만이다.
- NetworkPolicy는 주소와 포트까지만 본다. kind에서 에이전트가 뚫리면 이 PC의 Ollama에 추론뿐 아니라 모델을 받고 지우는 관리 API까지 부를 수 있다(시험해 보지 않았다). Ollama에는 인증이 없다. EKS에서는 [Model Gateway](model-gateway.md)가 경로를 제한한다.
- kind에는 ClusterNetworkPolicy가 없다. `defenseloop`의 네임스페이스 정책을 고칠 수 있는 쪽이 정책을 열면 에이전트가 인터넷까지 나간다([시험에서 연 것처럼](../../experiments/run-kind-isolation/README.md#결과)). 떠 있는 역할 가운데 이 정책을 고칠 권한을 가진 것은 없다.
- DB를 쓰는 Pod는 DNS를 물을 수 있고, CoreDNS는 클러스터 밖의 이름을 위로 넘긴다. 뚫린 Pod가 DNS 질의에 값을 실어 내보내는 것은 막지 못한다.
- 문서 색인 계정은 근거 문서를 새로 넣을 수 있어, 에이전트가 읽을 글을 바꿀 수 있다. 그래서 떠 있는 서버에 주지 않고 색인할 때만 쓴다.
