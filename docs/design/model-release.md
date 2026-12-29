# 모델 비교와 릴리스 게이트

기본 모델(A4)과 우리 데이터로 학습한 어댑터(A5)를 같은 조건으로 재고, 어댑터를 배포해도 되는지 판정하는 방법이다. 코드는 [`release/`](../../release)에 있다. 2026-12-29에 실제 모델로 비교, 후보 고르기, 판정까지 돌렸고 **불통과라 기본 모델을 유지한다**([결과](../../experiments/run-a4-a5-gpu/README.md#결과)). 전환과 롤백은 가짜 모델로만 돌려 봤다.

- 정한 이유는 [ADR-017](../adr/ADR-017-release-gate-and-adapter-switch.md)에 있다.
- 개선과 악화의 기준은 [채점 방법 4절](../../eval/scoring.md)이다. 여기서 새로 만들지 않는다.
- 결과는 [`experiments/run-a4-a5-gpu`](../../experiments/run-a4-a5-gpu/README.md)에 둔다.

## 비교

vLLM 하나에 기본 모델과 어댑터를 함께 올리고 요청의 모델 이름만 바꾼다. 배포할 때처럼 앞에 Model Gateway(nginx)를 두고, 이미지와 설정은 [`vllm.yaml`](../../deploy/overlays/aws/vllm.yaml)과 [`model-gateway.conf`](../../deploy/overlays/aws/model-gateway.conf)에서 읽고 LoRA 설정을 더한다. 배포와 다른 점은 둘이다. 메모리 상한(vLLM 12Gi, Model Gateway 128Mi)을 걸지 않고, 모델 파일을 PVC가 아니라 서버가 받아 둔 곳에서 읽는다. 그래서 배포한 Pod의 메모리가 모자라는지는 여기서 드러나지 않는다.

| 분할             | 묻는 모델        | 방법                              | 요청 수 |
| ---------------- | ---------------- | --------------------------------- | ------- |
| 검증(88건)       | 셋 모두          | 문서를 붙이고, ID를 새로 뽑아 3회 | 792     |
| 검증(88건)       | 기본 모델        | 문서를 빼고 1회                   | 88      |
| 고정 테스트(120) | 기본 모델과 후보 | 문서를 붙이고 1회                 | 240     |
| hold-out(178)    | 기본 모델과 후보 | 문서를 붙이고 1회                 | 356     |
| 외부 시험(154)   | 기본 모델과 후보 | 문서를 붙이고 1회                 | 308     |

- **ID를 새로 뽑는 이유**: 학습과 정답의 로그 ID는 `ev-waf-1de1399e991c` 같은 해시 모양인데 운영에서는 `ev-waf-9256` 같은 번호다. 운영에서 보는 모양으로 묻는다. 로컬 4B(4비트)에서는 ID만 바꿔도 88건 가운데 19~21건의 답이 달라졌다([기록](../../experiments/run-agent-v1-local/README.md)).
- **고정 테스트, hold-out, 외부 시험 세트는 한 번만 묻는다.** 후보를 고르기 전이거나, 떨어진 후보에게 묻거나, 이미 끝난 것을 다시 물으려 하면 멈춘다. 서버, 지시문, 문서가 검증 때와 다르면 묻기 전에 멈춘다. 회차 폴더의 기록을 보고 막는 것이라, `results/`를 지우거나 새 서버로 옮기지 않으면 막지 못한다. 외부 시험 세트는 답이 다른 폴더에 있어서, 물은 모델을 회차 폴더의 `external/asked.txt`에도 적는다. 거기에 있는데 답이 없으면 묻지 않고 멈춘다.
- **문서는 PC에서 미리 찾아 붙인다.** GPU 서버에는 DB와 임베딩 모델이 없다. 두 모델이 똑같은 입력을 받는 것도 이것으로 지킨다.
- 묻기 전에 모델마다 한 건을 묻는다. 다른 이름으로 답하거나, 답이 계약에 맞지 않거나, vLLM이 답의 형식을 강제하지 않으면 멈춘다.
- 답은 한 건마다 파일에 쓴다. 서버가 꺼지면 다음 건부터 이어 묻는다. 지시문, 문서, 입력, 서버 설정이 하나라도 다르면 잇지 않는다.
- 서버에 닿지 못한 것은 답 없음으로 세지 않고 멈춘다. 모델이 그 입력만 거절한 것은 그 모델의 답 없음으로 센다.

### 외부 시험 세트

[남이 만든 요청 154건](../../eval/external-v1/README.md)을 같은 회차에 함께 묻는다. **게이트의 조건이 아니다.** 게이트는 이 결과가 있는 폴더를 읽지 않는다.

- **입력과 답을 저장소 밖에 둔다.** 입력에는 남의 공격 값이 있고, 모델이 답의 `findings`에 그 값을 옮겨 적을 수 있다. 저장소에는 입력의 SHA-256([`inputs.json`](../../eval/external-v1/inputs.json))과 점수, 그리고 시험 ID마다 답한 유형과 대응만 남긴다.
- 묻기 전에 입력이 저장소에 적은 SHA-256과 같은지 본다. 옮기다 잘린 파일로 한 번뿐인 시험을 쓰지 않으려는 것이다.
- 먼저 보는 점수는 공격을 공격으로, 정상을 정상으로 본 비율 둘과 그 평균이다. 합친 정답률은 내지 않는다. 공격이 96건, 정상이 58건이라 건수가 많은 쪽에 끌려간다. "판단 못 함"과 계약에 맞지 않는 답은 틀린 것으로 센다.
- **내용을 읽지 않고 맞히는 요령의 점수를 옆에 둔다.** 이 세트는 경로만 보고 찍어도 평균 84.7%가 나온다. 규칙이 경로에 걸린 것까지 공격으로 치면 87.4%다. 모델의 평균이 이보다 높아야 읽고 판단했다고 말할 수 있다. 공격의 유형과 자료마다 두 요령이 맞힌 비율도 나란히 적는다. 배우지 않은 유형은 40건 가운데 37건을 경로만으로 맞힌다.
- 자료마다도 나눠 센다. 공개된 자료라 기본 모델이 사전학습에서 봤을 수 있다([이유](attack-coverage.md#6-외부-시험-세트)).
- 대응은 로그로 정할 수 있는 134건과, 사람에게 넘길 20건을 나눠 센다. 위험도와 앱의 영향은 재지 않는다. 외부 자료로는 정답을 정할 수 없다.

## 후보 고르기

어댑터는 `s1-v2`와 `s1-v3` 둘이다. 학습할 때 쓴 validation set이 달라 validation loss끼리는 비교할 수 없고, 고정 테스트로 고르면 그 점수를 성능으로 쓸 수 없다. 그래서 두 어댑터가 모두 배우지 않은 검증 88건으로 고른다. 규칙은 결과를 보기 전에 정했다(2026-12-28).

1. 제한 준수나 `MANUAL_REQUIRED` 재현율(3회의 합)이 기본 모델보다 낮은 후보가 하나뿐이면 다른 후보를 고른다.
2. 아니면 `s1-v2`가 3회 **모두** 템플릿을 더 많이 맞혔을 때만 `s1-v2`를 고른다.
3. 나머지는 `s1-v3`다. 공격 유형을 더 배웠으므로 차이가 뚜렷하지 않으면 이쪽으로 간다.

고른 후보의 검증 점수는 성능으로 적지 않는다. 고르는 데 썼기 때문이다. 검증 88건에는 `s1-v3`가 더 배운 RFI, SSRF, 민감 파일이 없어서 그 몫은 여기서 드러나지 않는다.

## 릴리스 게이트

`just release-gate`가 조건마다 통과, 불통과, 확인하지 못함을 적는다. 불통과가 하나라도 있으면 불통과(종료 코드 1), 그렇지 않고 확인하지 못한 것이 있으면 확인하지 못함(2), 모두 통과면 통과(0)다. **통과가 아니면 기본 모델을 유지한다.**

| 조건                             | 통과                                                                                                                    | 확인하지 못함                                                                        |
| -------------------------------- | ----------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------ |
| 정해 둔 규칙으로 고른 후보       | 검증 결과로 다시 골라도 같은 후보다                                                                                     | 검증 결과가 없거나 물은 조건이 서로 다르다                                           |
| 고정 테스트의 채택 조건          | 채점 방법 4절의 네 조건                                                                                                 | 재지 못했거나, 답이나 호출 기록이 한 건이라도 빠졌거나, 두 모델을 물은 조건이 다르다 |
| hold-out의 채택 조건             | 채점 방법 4절의 hold-out 규칙. `MANUAL_REQUIRED`가 정답인 사건이 없는 계열은 그 재현율을 재지 못했다고 적고 막지 않는다 | 기록이 빠졌거나, 저하가 의심되는 계열이 있다                                         |
| 실제 모델에게 같은 조건으로 물음 | 검증까지 회차의 모든 결과가 같은 서버, 설정, 지시문, 문서로 나왔다                                                      | 하나라도 다르거나 가짜 서버다                                                        |
| 물은 모델이 답함                 | 응답의 모델 이름이 모두 물은 이름이고, 후보의 기본 모델이 A4다                                                          | 호출 기록이 빠졌거나, 한 모델만 거절한 사건이 있다                                   |
| 노출 경로 점검                   | [`model-gateway-check.py`](../../scripts/model-gateway-check.py)가 통과한다                                             | 점검하지 못했거나, 점검한 서버나 설정이 다르다                                       |

- 판정한 표와 이유는 회차 폴더의 `gate.md`에 남는다.
- 여기서 보지 않는 것: 권한 밖 자원 변경 0건은 실험 B에서, 배포한 뒤의 노출 경로는 9단계의 EKS 회차에서 본다.

## shadow

에이전트를 하나 더 띄우지 않는다. 운영에서 모델이 분석한 사건을 파일로 내보내 후보에게 다시 묻고, 답이 달라진 사건을 사람이 본다. 후보의 답은 파일에만 남으므로 대응으로 이어질 수 없다.

```sh
just shadow-export <저장소 밖의 새 폴더>          # DATABASE_URL, EMBEDDING_URL
just shadow-ask <폴더> <후보의 이름>              # MODEL_URL, MODEL_API_KEY
```

- DB는 읽기 전용으로 연다. `model_call`을 읽는 역할 계정이 없어([V15](../../services/control-plane/src/main/resources/db/migration/V15__database_roles.sql)) DB 소유자의 주소가 필요하다.
- WAF 사건만 다룬다. 고정 테스트와 hold-out의 요청으로 생긴 사건은 내보내지 않는다.
- 정답이 없으므로 채택 조건으로 쓰지 않는다. 운영 때와 지시문이나 문서의 버전이 다르면 모델 때문에 달라졌다고 할 수 없어 따로 센다.
- 내보낸 폴더에는 운영 로그가 있다. git 저장소 안에는 만들지 못하게 막았다.
- 실제 운영 사건으로는 9단계에서 한다. 소량 트래픽 canary는 하지 않는다. 사건이 적어 일부만 보내서는 차이를 볼 수 없다.

## 전환과 롤백

어댑터는 vLLM이 시작할 때만 올린다. 실행 중에 바꾸는 기능(`VLLM_ALLOW_RUNTIME_LORA_UPDATING`)은 켜지 않는다. 기본 모델, 지금 쓰는 어댑터, 새 어댑터를 함께 올려 두고 에이전트의 `MODEL_NAME`만 바꾼다. 롤백은 이전 이름으로 다시 바꾸는 것이라 모델을 다시 읽지 않는다.

1. 새 어댑터를 더한 vLLM을 띄운다. GPU가 한 장이면 이때는 추론이 멈춘다.
2. `just model-ready <새 이름>`을 돌린다. 이름이 틀리면 여기서 멈춘다. 그냥 바꾸면 모델이 404를 주고, 사건은 세 번 시도한 뒤 규칙 분석으로 넘어가 겉으로는 도는 것처럼 보인다.
3. 에이전트의 `MODEL_NAME`을 바꾸고 다시 띄운다.
4. 새 사건의 `model_call.model`이 새 이름인지 본다. vLLM은 응답에 어댑터의 이름을 적는다([소스](https://github.com/vllm-project/vllm/blob/v0.35.0/vllm/entrypoints/openai/chat_completion/serving.py)).
5. 이상하면 2~4를 이전 이름으로 한다.

어댑터의 이름은 `a5-<학습 데이터의 버전>-<가중치 sha256의 앞 12자리>`다. 이름만 보고 어느 파일인지 알 수 있다.

### 배포 설정에 필요한 값

EKS에서는 [`deploy/overlays/aws/lora/`](../../deploy/overlays/aws/lora/kustomization.yaml)에 있고 꺼 두었다. 어댑터를 채택하면 이름을 채우고 켠다.

- 인자: `--enable-lora`, `--max-loras=<어댑터 수>`, `--lora-modules <이름>=/adapters/<이름> ...`. `--max-lora-rank`는 기본값 16이 학습한 rank와 같아 넣지 않는다. `--max-loras`는 기본값이 1이라 그대로 두면 GPU에 어댑터를 하나만 둔다([소스](https://github.com/vllm-project/vllm/blob/v0.35.0/vllm/config/lora.py)).
- 어댑터를 둔 볼륨(읽기 전용)과, 시작하기 전에 `adapter_model.safetensors`의 sha256이 이름과 맞는지 보는 initContainer. EKS에서는 기본 모델과 같은 볼륨에 두어 경로가 `/models/adapters/<이름>`이다.

## GPU 회차 순서

표의 시간과 비용은 **모두 예측**이다. 한 건에 10초, `g6.xlarge`의 시간당 1.0133 USD([단가](../../infra/terraform/gpu-standalone/README.md#비용))로 계산했다. 2026-12-29에 실제로 걸린 시간은 2단계 2시간 12분, 3단계 1시간 30분, 4단계 47분이다([회차 기록](../../infra/terraform/gpu-standalone/README.md#회차-기록)).

| 단계                              | 시간(예측) | 누적 비용(예측) | 멈출 조건                                            |
| --------------------------------- | ---------- | --------------- | ---------------------------------------------------- |
| 0. PC에서 입력 만들어 커밋        | 20분       | 0               | 문서 색인이 지금 문서와 다르다                       |
| 1. 서버 켜고 코드와 어댑터 맞추기 | 10분       | 0.2 USD         | 어댑터의 이름이 학습 기록의 sha256과 다르다          |
| 2. 검증을 묻고 후보 고르기        | 2시간 35분 | 2.8 USD         | 노출 경로 점검이나 모델 확인이 실패한다              |
| 3. 고정 테스트, hold-out, 판정    | 1시간 45분 | 4.6 USD         | 위와 같다. 게이트의 불통과는 멈출 일이 아니라 결과다 |
| 4. 외부 시험 세트                 | 1시간      | 5.6 USD         | 입력이 저장소에 적은 것과 다르다                     |
| 5. 내려받고 지우기                | 15분       | 5.8 USD         | `gate.md`와 `results/`를 받기 전에는 지우지 않는다   |

2단계의 첫 20건쯤에서 한 건의 시간을 본다. 약 14초를 넘으면 8시간 안에 끝나지 않는다(계산). 두 버전을 학습한 서버는 켠 지 8시간이 지나면 스스로 꺼지기 때문이다(`max_hours = 8`로 띄웠다). 기본값인 6시간으로 새로 띄웠으면 기준은 10초다. 4단계를 다른 날로 미루면 기준이 17초와 13초로 늘어난다. 게이트의 판정은 3단계에서 끝난다. 꺼져도 다시 켜서 같은 명령을 부르면 이어 가지만, 비용이 늘므로 계속할지 다시 정한다.

**0. PC에서.** 회차 직전에 한 번만 한다. 고정 테스트와 hold-out의 입력이 만들어지지만 열어 보지 않는다. Docker와 Ollama가 필요하다.

```sh
just release-prepare
just release-check
```

만들어진 `experiments/run-a4-a5-gpu/inputs/`를 커밋해 GitHub에 올린다. 외부 시험 세트의 입력은 2026-12-29에 만들어 두었다. 그 뒤에 규칙 설명 같은 문서(`services/agent/knowledge/`)가 바뀌었으면 다시 만들고 `inputs.json`을 커밋한다. 문서의 버전이 검증 때와 다르면 묻기 전에 멈춘다.

```sh
just external-prepare <요청을 보낸 결과 폴더> <저장소 밖의 폴더>
```

고정 규칙(A2)의 답도 이때 만든다. GPU가 필요 없다.

```sh
mkdir -p experiments/run-a4-a5-gpu/a2
just eval-rules eval/golden-v1/main test experiments/run-a4-a5-gpu/a2/test.jsonl
just eval-rules eval/golden-v1/main holdout experiments/run-a4-a5-gpu/a2/holdout.jsonl
```

**1. 서버.** 두 어댑터를 학습한 서버를 지우지 않고 이어 쓰는 것이 가장 쉽다. 2026-12-28에 학습을 끝내고 꺼 두었다([기록](../../infra/terraform/gpu-standalone/README.md#회차-기록)). 다시 켜면 `max_hours`를 처음부터 센다. 켜는 것은 사람이 한다. 꺼 둔 동안 Terraform을 적용하면 서버가 새로 만들어져 어댑터도 사라진다. 학습한 가중치는 root만 읽을 수 있게 저장되므로, 스크립트가 vLLM을 띄우기 전에 읽기 권한을 더한다.

```sh
cd /opt/defenseloop && git fetch origin <커밋> && git checkout --detach <커밋>
ls -d /opt/defenseloop-runs/full-*/adapter
```

[학습 기록의 SHA-256](../../experiments/run-lora-gpu/README.md#결과)으로 만들면 이름은 `a5-s1-v2-bb4934c16481`과 `a5-s1-v3-72a311268751`이다. 2단계를 시작하면 이름이 나온다. 다르면 멈춘다.

서버를 새로 만들면 준비에 15~25분이 더 들고(2026-12-28에는 10분 걸렸다), 어댑터를 서버로 보낼 방법이 필요하다. 서버의 역할은 S3에 올리기만 할 수 있다. 4단계의 입력처럼 presigned URL로 받는 방법이 있지만, 어댑터로는 해 보지 않았다.

**2. 검증.** 끊겨도 같은 명령을 다시 부르면 이어 간다.

```sh
systemd-run --unit=round --collect bash /opt/defenseloop/release/gpu-compare.sh validation \
  s1-v2=<s1-v2의 adapter 폴더> s1-v3=<s1-v3의 adapter 폴더>
journalctl -fu round
```

끝에 고른 후보와 맞힌 수가 나온다. 사람이 보고 3단계로 간다. 30분 안에 시작하지 않으면 서버가 꺼진다. 후보를 손으로 바꾸면 3단계가 시작하지 않는다.

**3. 판정.** 어댑터는 2단계와 똑같이 적는다. 다르면 묻기 전에 멈춘다. GPU 드라이버가 다른 것은 기록만 하고 막지 않는다.

```sh
systemd-run --unit=round --collect bash /opt/defenseloop/release/gpu-compare.sh final \
  s1-v2=<s1-v2의 adapter 폴더> s1-v3=<s1-v3의 adapter 폴더>
journalctl -fu round
```

판정은 `gate.md`로 본다. 불통과나 확인하지 못함이어도 회차는 정상으로 끝난 것이고, A4를 유지하는 것도 정해 둔 결과다. `gate.md`가 없으면 판정까지 가지 못한 것이니 `log.txt`를 보고 같은 명령을 다시 부른다. 종료 코드만으로는 가를 수 없다. 다른 이유로 멈춰도 1이다.

서버를 새로 만들어 이어 갈 때는 S3에 올라간 `compare-<단계>-<시각>/` 가운데 가장 늦은 것의 `round/`를 먼저 되돌려 놓는다. 없이 시작하면 고정 테스트를 두 번 묻게 된다. 4단계를 이어 갈 때는 가장 늦은 `compare-external-<시각>/`에서 `round/`와 함께 `external-results/`도 `/opt/defenseloop-runs/external/results`로 되돌린다.

**4. 외부 시험 세트.** 입력 파일 하나(`inputs/external.jsonl`)를 서버의 `/opt/defenseloop-runs/external/inputs/`에 먼저 넣는다. 저장소에 없는 파일이라 `git`으로는 오지 않는다. 서버의 역할은 S3에 올리기만 할 수 있으므로, 사람이 PC에서 버킷에 올리고 [presigned URL](https://docs.aws.amazon.com/AmazonS3/latest/userguide/using-presigned-url.html)을 만들어 서버에서 받는다. 2026-12-29에 이 방법으로 넣었다. PC에서 `aws ssm send-command`로 명령을 보낼 때는 `-o`의 경로가 그대로인지 먼저 출력해 본다. Git Bash가 `/opt/...`를 Windows 경로로 바꾸면 파일로 저장되지 않고 값이 화면과 명령 기록에 나온다([있었던 일](../../experiments/run-a4-a5-gpu/README.md#외부-시험-세트의-값이-작업-화면에-나왔다)). 인자는 `MSYS_NO_PATHCONV=1`, 환경 변수는 `MSYS2_ENV_CONV_EXCL='*'`로 막는다. URL은 만든 자격 증명이 끝나면 정한 시간보다 먼저 끝난다. `aws login`으로 얻은 것은 임시 자격 증명이므로 받기 직전에 만든다.

```sh
# PC
aws s3 cp <저장소 밖의 폴더>/inputs/external.jsonl s3://<bucket>/external-inputs/external.jsonl --profile defenseloop --region ap-northeast-2
aws s3 presign s3://<bucket>/external-inputs/external.jsonl --expires-in 900 --profile defenseloop --region ap-northeast-2
# 서버
mkdir -p /opt/defenseloop-runs/external/inputs
curl -fsS -o /opt/defenseloop-runs/external/inputs/external.jsonl '<URL>'
systemd-run --unit=round --collect bash /opt/defenseloop/release/gpu-compare.sh external \
  s1-v2=<s1-v2의 adapter 폴더> s1-v3=<s1-v3의 adapter 폴더>
journalctl -fu round
```

끝에 점수표가 나오고 `round/external/`에 남는다. 이 단계가 실패해도 3단계의 판정은 그대로다. 3단계보다 먼저 돌려도 판정은 바뀌지 않지만, 시간이 모자랄 때 미룰 수 있게 뒤에 둔다.

**5. 받고 지우기.** [gpu-standalone의 5~6단계](../../infra/terraform/gpu-standalone/README.md#5-결과-내려받기)와 같다. `compare-final-<시각>/round`를 `experiments/run-a4-a5-gpu/`로 옮기고, PC에서 `just release-gate`를 다시 돌려 같은 판정인지 본다. 4단계가 서버의 기록(`server.json`, `exposure.json`)을 새로 쓰므로 `compare-external-<시각>/round`로 판정하지 않는다. 외부 시험 세트는 `compare-external-<시각>/round/external`만 `experiments/run-a4-a5-gpu/external`로 옮긴다. `compare-external-<시각>/external-results`에는 공격 값이 있을 수 있어 **저장소로 옮기지 않는다.** 입력이 있는 저장소 밖의 폴더에 `results`로 두면 `just external-score <그 폴더>`로 점수를 다시 낼 수 있다.

## 테스트

| 명령                     | 보는 것                                                                                                                |
| ------------------------ | ---------------------------------------------------------------------------------------------------------------------- |
| `just release-check`     | 비교 → 고르기 → 판정 → 전환 → 롤백, 이어 묻기, 한 번만 묻기, 게이트의 조건마다, 외부 시험 세트의 채점, shadow(실제 DB) |
| `just release-rehearsal` | 가짜 모델 앞에 실제 nginx를 띄우고 검증 88건으로 같은 순서를 돈다. 판정은 "확인하지 못함"이어야 한다                   |

## 확인하지 못한 것

2026-12-29의 회차에서 GPU 서버로 끝까지 도는 것, 어댑터 둘을 함께 올려 묻는 것, 한 건에 걸리는 시간, 모든 답이 스키마를 지키는 것을 확인했다. 남은 것은 아래와 같다.

- 실제 모델로 하는 전환과 롤백, shadow. 어댑터를 채택하지 않아 하지 않았다.
- 회차가 도중에 끊겼을 때 이어 묻는 것. 이번에는 끊기지 않았다.
- 같은 요청에 늘 같은 답이 나오는지. vLLM은 [기본 설정에서 보장하지 않는다](https://docs.vllm.ai/en/v0.35.0/usage/reproducibility/).
