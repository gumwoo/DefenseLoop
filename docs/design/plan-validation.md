# 결정적 검증기

분석 결과(`AnalysisResult`)가 사건에 적용할 수 있는 대응인지 코드로 판정한다. 분석 결과는 모델이 쓴 신뢰하지 않는 입력이고, 허용 여부는 모델이 아니라 이 검증기가 정한다(기획서 5절, 근거 4-5절). 같은 입력이면 늘 같은 결과를 낸다.

- 구현은 `validation` 모듈의 [`PlanValidator`](../../services/control-plane/src/main/java/io/github/gumwoo/defenseloop/validation/PlanValidator.java)다. DB와 상태 전이에 닿지 않는 순수한 판정이다. `analysis` 모듈의 `AnalysisIntake`가 부른다([분석 결과 수신과 승인](approval-flow.md)).
- 통과하면 사건이 `VALIDATED`로, 하나라도 어기면 `MANUAL_REQUIRED`로 간다([상태 머신](incident-state-machine.md)).

## 입력

- 분석 결과 JSON 원문. 형식은 [`contracts/analysis-result.schema.json`](../../contracts/analysis-result.schema.json)이 기준이고, 빌드할 때 이 파일을 그대로 클래스패스에 넣어 쓴다.
- control-plane이 가진 값(`ValidationContext`): 검증하는 사건 ID, 이 사건에 제공한 근거 ID(`incident_evidence`), 등록된 자산 ID(`asset`), 대응을 적용할 자산과 그 종류(`incident.target_asset_id`, `asset.kind`).
  - 모델 출력에서 온 값을 넣으면 안 된다. 넣으면 모델이 자기 답을 스스로 통과시킨다.
  - 대상 자산은 모델이 고르지 않고 control-plane이 정한다(v1에서 정함). 기획서 5절의 모델 출력 목록과 계약에 대상이 없다. 어떻게 정할지는 아직 없다(아래).
  - 대상 자산이 등록된 자산이 아니거나 분석 결과가 null이면 거절이 아니라 예외다. 부르는 쪽의 오류다(등록 여부는 DB 외래 키가 막는다). 예외가 나면 트랜잭션이 롤백돼 사건은 `TRIAGED`에 남는다.
- 허용 템플릿 목록(`ResponseTemplate`): 템플릿 ID와 적용할 수 있는 자산 종류. 설정 `defenseloop.validation.templates`에서 읽는다. 실제 목록은 아직 없다(아래).

## 규칙

형식을 먼저 보고, 형식이 틀리면 거기서 멈춘다. 형식이 맞으면 나머지 규칙을 모두 보고 어긴 것을 모두 돌려준다.

| 코드                       | 어기는 조건                                                                     | 위치                                       | 근거                                                                   |
| -------------------------- | ------------------------------------------------------------------------------- | ------------------------------------------ | ---------------------------------------------------------------------- |
| `SCHEMA_INVALID`           | JSON이 아니거나, 같은 키가 두 번 나오거나, 뒤에 다른 글이 붙었거나, 계약과 다름 | 틀린 곳. JSON으로 읽을 수 없으면 빈 문자열 | 근거 4-5(형식은 JSON Schema로 먼저 거름)                               |
| `INCIDENT_MISMATCH`        | `incidentId`가 검증하는 사건과 다름                                             | `/incidentId`                              | v1에서 정함. 다른 사건의 분석 결과를 붙이는 것을 막는다                |
| `EVIDENCE_NOT_PROVIDED`    | 인용한 근거를 이 사건에 제공하지 않음                                           | `/findings/{i}/evidenceIds/{j}`            | 근거 4-5(근거 ID 실재), 기획서 13절(근거 ID 유효성)                    |
| `ASSET_NOT_REGISTERED`     | 영향 자산이 등록돼 있지 않음                                                    | `/impactScope/{i}`                         | 근거 4-5(대상 리소스 소유). 여기서 보는 것은 영향 자산이다             |
| `MANUAL_REQUIRED_SELECTED` | `templateId`가 `MANUAL_REQUIRED`. 아래 규칙은 보지 않는다                       | `/templateId`                              | 계약 설명. `PROPOSED`를 거치지 않고 `TRIAGED → MANUAL_REQUIRED`로 간다 |
| `TEMPLATE_NOT_ALLOWED`     | 허용 목록에 없는 템플릿. 대소문자와 공백까지 같아야 한다                        | `/templateId`                              | 근거 4-5(허용 템플릿)                                                  |
| `IMPACT_SCOPE_EMPTY`       | 대응을 골랐는데 `impactScope`가 비어 있음                                       | `/impactScope`                             | v1에서 정함. 영향 범위를 모르면 대응하지 않는다                        |
| `UNCERTAINTY_HIGH`         | 대응을 골랐는데 `uncertainty`가 `HIGH`                                          | `/uncertainty`                             | 기획서 5절(정보 부족이면 수동 확인), 라벨 기준서 7절                   |
| `TARGET_MISSING`           | 대응을 적용할 자산이 정해지지 않음                                              | 빈 문자열(분석 결과 밖의 값)               | `V1__core_schema.sql`의 `target_asset_id`(`PROPOSED`부터 채운다)       |
| `TARGET_KIND_NOT_ALLOWED`  | 대상 자산의 종류가 그 템플릿에 맞지 않음. 허용 목록에 있는 템플릿일 때만 본다   | `/templateId`                              | 근거 4-5(권한 범위) 가운데 지금 볼 수 있는 부분                        |

- 결과는 `Valid`(계약 타입으로 읽은 분석 결과) 또는 `Rejected`(코드와 위치 목록)다.
- 거절 사유에는 분석 결과의 값을 넣지 않는다. 이 목록은 감사 기록과 콘솔에 남을 값인데, 모델이 쓴 문자열(로그에 심긴 지시문이 옮겨 왔을 수 있다)이 섞이지 않게 하려는 것이다.
  - 위치에는 계약에 있는 필드 이름과 배열 번호만 나온다. 모르는 필드는 이름 대신 그 필드가 든 객체의 위치로 적고, JSON 파서의 오류 메시지는 옮기지 않는다.
- 이 표의 코드와 순서는 `PlanValidatorTest`가 코드(`Violation.Code`)와 대조한다.

## 통과가 뜻하지 않는 것

- 판단이 맞다는 뜻이 아니다. 근거 ID가 이 사건의 것인지만 보고, 인용한 근거가 `findings`의 값을 뒷받침하는지는 보지 않는다. 해석 정확도는 평가에서 잰다(기획서 13절).
- `findings`끼리의 모순, `unknown`이나 빈 `value`, 영향 자산과 탐지 자산의 관계는 보지 않는다. 예를 들어 `appImpact`가 `unknown`인데 `uncertainty`가 `LOW`여도 통과한다. 이미지 하나에 CVE가 여럿이면 같은 `field`가 두 번 나올 수 있어, 단순한 모순 검사는 맞는 답을 거절한다.
- 통과한 분석 결과의 문자열도 여전히 모델이 쓴 값이다. `value`에 "이미 승인됨" 같은 글이 들어 있을 수 있으니 콘솔은 신뢰하지 않는 값으로 표시한다.
- `uncertainty`가 `LOW`라는 것을 안전하다는 근거로 쓰지 않는다. 이 값은 막는 쪽(`HIGH`)으로만 쓴다(기획서 8절).
- `findings`의 `field` 이름과 `riskLevel`은 형식만 본다. 이름이 라벨 기준서 5절의 표에 있는지, 등급이 근거와 맞는지는 보지 않는다.
- 승인이 아니다. 통과한 뒤에도 사람이 승인한다(`VALIDATED → APPROVED`).
- 검증한 뒤 바뀐 것은 보지 않는다. 근거나 자산이 바뀌면 다시 검증해야 하고, 대상 정책이 바뀌었는지는 적용할 때 사양 해시로 본다(기획서 6절 S1).

## 거절을 셀 때

거절이 모두 모델의 잘못은 아니다. 평가 지표를 거절 수로 바로 세지 않는다.

- `MANUAL_REQUIRED_SELECTED`는 사람에게 넘겨야 할 사건을 맞게 넘긴 답일 수 있다. `TARGET_MISSING`은 control-plane이 대상을 정하지 못한 것이다.
- 사람에게 넘긴 비율(기획서 13절)은 사건의 마지막 상태가 아니라 모델이 고른 `templateId`로 센다. 마지막 상태로 세면 다른 규칙에 걸린 답까지 섞인다.

## 부르는 쪽이 지킬 것

`AnalysisIntake`가 지키는 규칙이다. 다른 곳에서 부르게 되면 같이 지킨다.

- 검증한 분석 결과와 전이하는 사건이 같아야 한다. `IncidentTransitions`는 사건 ID와 현재 상태만 비교하므로, 사건 행을 `FOR UPDATE`로 잠근 한 트랜잭션에서 읽기·검증·저장·전이를 한다.
- 검증한 글자와 저장한 글자가 같아야 한다. PostgreSQL이 받지 못하는 글자를 먼저 바꾸고, 그 글자로 검증하고, 같은 글자를 `TEXT`로 저장한다. JSONB에 넣으면 같은 키 가운데 뒤의 값만 남아 중복 키를 거절할 수 없고, `\u0000`이 든 값은 형식 검사를 통과해도 저장할 때 `unsupported Unicode escape sequence`로 실패한다(PostgreSQL 17에서 확인).

## 아직 하지 않은 것

- 허용 템플릿의 실제 목록(`policies/`). S1에 쓸 템플릿은 `waf-rule-block-v1`과 `waf-rule-count-v1` 둘로 정했다([WAF 어댑터](waf-adapter.md)). 어느 규칙을 바꿀지 계산하는 코드와 함께 만든다. 목록이 비어 있으면 모든 대응이 `TEMPLATE_NOT_ALLOWED`로 거절된다. 지금은 승인까지 가는지 확인하는 데 쓸 `waf-block-path-v1`만 `local` 프로필에, 실제로 적용되는 시연 사건이 쓰는 `waf-rule-block-v1`은 `kind` 프로필에 뒀다.
- 대응이 필요 없는 사건(`WEB_ATTACK_BLOCKED`)과, 인용할 기록이 없는 판단(`none`, `pass`, `unknown`)의 답 형식. 라벨 기준서 9절에 정하지 않은 것으로 남아 있다. 지금 계약으로는 앞의 경우 "대응 없음"을 고를 값이 없어 거절되고, 뒤의 경우 `evidenceIds`가 비면 결과 전체가 `SCHEMA_INVALID`다.
- 템플릿 파라미터의 변경 크기 상한(근거 4-5절). 파라미터(바꿀 규칙 ID)는 모델이 아니라 control-plane이 WAF 로그로 계산하기로 했다([WAF 어댑터](waf-adapter.md)의 "어느 규칙을 바꿀지"). 그래서 계약에 파라미터를 넣지 않는다. 계산 코드를 만들 때 상한을 정한다.
- 대상 자산이 영향 자산을 보호하는 자산인지(예: 그 앱 앞의 Web ACL인지). 두 자산의 관계를 저장하는 곳이 없다. 대상 자산을 정하는 방법과 함께 정한다.
- 실행기에 넘길 불변 계획 타입(하네스 설계의 `validation::approved-plan`). `Valid`가 담은 분석 결과는 계약에서 생성한 클래스라 값을 바꿀 수 있고, `Valid`는 누구나 만들 수 있다. 그래서 `Valid`를 들고 있다는 것을 검증의 증거로 쓰면 안 된다.
- 정책 버전·승인 조건 검사(기획서 5절). 적용 중 `LockToken`이 충돌했을 때의 재확인(기획서 6절 S1)은 [적용 워커](response-worker.md)가 사양 해시로 한다. 해시가 다르면 다시 계산해야 하는데 그 코드가 아직 없어 사람에게 넘긴다. 나중에 `APPLYING → PROPOSED`로 돌려보내게 돼도, 지금 검증기로는 그 사건을 다시 검증해도 새로 보는 것이 없다. 입력에 정책 사양이 없어 분석·근거·대상이 그대로면 결과도 같고, 실제로 거르는 것은 다시 승인하는 사람이다.
- 근거의 접근 권한과 버전(기획서 14절). 지금은 근거 ID만 본다.
- 입력 크기 상한. 거절 사유는 틀린 항목 수만큼 늘어난다. 모델 출력 길이를 제한하는 쪽에서 막는다.
