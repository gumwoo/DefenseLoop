# gpu-standalone

개발계획 7단계의 GPU 학습 회차와 8단계의 A4·A5 비교에서 쓰는 GPU 서버 한 대다. 2026-12-28에 처음 띄워 `s1-v2`와 `s1-v3`를 학습했고, 2026-12-29에 다시 켜서 비교했고, 2026-12-30에 한 번 더 켜서 학습한 레코드를 다시 물었다([회차 기록](#회차-기록)). 순서표의 시간과 비용은 그 전에 적은 예측 그대로다.

## 구성

- EC2 한 대. 기본은 `g6.xlarge`(L4, VRAM 24GB)이고, 재고가 없으면 `g6.2xlarge`, `g5.xlarge` 순으로 바꾼다. 셋 다 GPU 한 장, 24GB다.
- AMI는 AWS의 [Deep Learning Base OSS Nvidia Driver GPU AMI (Ubuntu 24.04)](https://docs.aws.amazon.com/dlami/latest/devguide/aws-deep-learning-x86-base-gpu-ami-ubuntu-24-04.html)의 최신판이다. NVIDIA 드라이버, Docker, NVIDIA Container Toolkit, SSM Agent가 들어 있다. PyTorch는 [`uv.lock`](../../../training/uv.lock)으로 설치한다.
- 디스크 150GB(gp3, 암호화). 학습 패키지, 모델, vLLM 이미지, 어댑터를 둔다.
- 접속은 SSH 없이 SSM Session Manager로만 한다. 보안 그룹은 들어오는 연결을 하나도 열지 않고, 나가는 연결은 443만 연다. 인스턴스 메타데이터는 IMDSv2만 받는다.
- VPC는 만들지 않고 기본 VPC를 쓴다. 가용 영역을 정하지 않아 AWS가 고른다.
- 결과를 받을 S3 버킷. 서버의 역할은 이 버킷에 올리는 것만 할 수 있고 읽거나 지우지 못한다.

켜질 때 [`user_data.sh.tftpl`](user_data.sh.tftpl)이 저장소의 정한 커밋, 학습 패키지, 모델, vLLM 이미지를 받아 둔다. 학습은 저절로 시작하지 않는다.

### 켜 둔 채 잊었을 때

- 켜진 지 6시간(`max_hours`)이 지나면 서버가 스스로 꺼진다. 다시 켜면 처음부터 센다.
- `gpu-round.sh`는 한 단계가 끝나면, 실패했어도, 30분 뒤에 서버를 끈다. 다음 단계를 시작하면 취소된다.
- 꺼지면 "정지" 상태가 된다. GPU 요금은 멈추고 디스크 요금만 하루에 약 0.45 USD 나온다(예측). 지운 것이 아니므로 끝나면 꼭 `destroy`한다.
- 준비하다가 실패해도 자동 정지는 걸려 있다. `user_data`가 가장 먼저 건다.

## 비용

2026-12-24에 공시된 서울 온디맨드 단가로 계산했다(실측 아님). 디스크 150GB(월 0.0912 USD/GB, 730시간으로 나눔)와 공인 IPv4(0.005)를 더했고, S3와 데이터 전송은 뺐다.

| 인스턴스     | 단가(USD/시간) | 디스크·IPv4 포함 | 3시간 | 6시간 | 40시간 |
| ------------ | -------------- | ---------------- | ----- | ----- | ------ |
| `g6.xlarge`  | 0.9896         | 1.0133           | 3.04  | 6.08  | 40.53  |
| `g6.2xlarge` | 1.20208        | 1.2258           | 3.68  | 7.35  | 49.03  |
| `g5.xlarge`  | 1.237          | 1.2607           | 3.78  | 7.56  | 50.43  |

7~8단계를 합친 상한은 GPU 40시간이다. 데이터 버전 하나를 학습하는 회차는 약 3시간으로 예측하고 6시간을 넘기지 않는다. 두 버전을 함께 학습하면 8시간을 넘기지 않는다([아래](#두-버전을-모두-학습할-때)).

## 켜기 전 확인

- [ ] 학습 레코드가 확정됐다. 모델에게 묻는 형식을 바꾸면 레코드를 다시 만들어야 하므로 그 뒤에 켠다.
- [x] [노트북의 4B 확인](../../../experiments/run-qlora-local/README.md)을 통과했다. 서버에서 쓸 학습 코드로 돌린다. 2026-12-28에 커밋 `4e19564`로 돌렸다.
- [ ] 이 폴더, `training/`, 레코드가 모두 든 커밋이 GitHub에 있다. 서버는 그 커밋을 받아 쓴다.
- [ ] `just training-check`가 통과한다.
- [ ] `python scripts/aws-leftover-check.py`에 남은 것이 없다.
- [ ] Session Manager 플러그인이 있다. PowerShell에서 `session-manager-plugin --version`으로 본다.
- [ ] 앞으로 4시간쯤 볼 수 있다. 두 버전을 학습하면 7시간쯤이다.

## 회차 순서표

명령은 저장소 루트의 Git Bash에서 돌린다. `apply`, `destroy`, S3 비우기는 사람이 한다.

| 단계                         | 시간(예측) | 누적 비용(예측, `g6.xlarge`) | 멈출 조건                                           |
| ---------------------------- | ---------- | ---------------------------- | --------------------------------------------------- |
| 1. 띄우기                    | 5분        | 0.1 USD                      | plan이 "추가 9"가 아니다. 세 종류 모두 재고가 없다  |
| 2. 준비 기다리기             | 15~25분    | 0.5 USD                      | `error`로 끝난다. 45분이 지나도 안 끝난다           |
| 3. `check`(8건, 40 step)     | 10~15분    | 0.8 USD                      | 하나라도 실패한다. 레코드당 8초가 넘는다            |
| 4. `full`과 vLLM 확인        | 95~125분   | 2.9 USD                      | 하나라도 실패한다. loss가 NaN이면 스크립트가 멈춘다 |
| 5. 결과 내려받기             | 5분        | 3.0 USD                      | 아래의 파일이 다 없으면 지우지 않는다               |
| 6. 지우기와 남은 리소스 확인 | 10분       | 3.1 USD                      | 남은 것이 없다고 나올 때까지 끝난 것이 아니다       |

누적 비용은 시간을 긴 쪽으로 잡아 더했다. 멈춘다는 것은 다음 단계로 가지 않고, 기록을 받고, 서버를 지운다는 뜻이다. 원인이 뻔하면 30분까지는 켠 채로 고친다("고친 코드로 다시"). 넘으면 지우고 PC에서 고친다.

### 두 버전을 모두 학습할 때

표는 `s1-v2` 하나의 것이다. [`s1-v3`](../../../training/s1-v3/README.md)까지 한 회차에 학습하려면 `s1-v2`로 3~4단계를 끝낸 뒤 버전 이름만 바꿔 3~4단계를 되풀이한다. `check`도 버전마다 통과해야 한다. 앞 단계가 끝나고 30분 안에 다음 단계를 시작하지 않으면 서버가 꺼진다. 2026-12-28에는 이렇게 두 버전을 모두 학습했다.

| 더하는 단계              | 시간(예측) |
| ------------------------ | ---------- |
| `check s1-v3`            | 10~15분    |
| `full s1-v3`와 vLLM 확인 | 115~160분  |

- 회차 전체는 4시간 25분~6시간, 긴 쪽으로 6.1 USD다(예측, `g6.xlarge`). 학습 건수(548건)에 `s1-v2`와 같은 레코드당 3.5~5초를 곱하고, 학습 말고 드는 시간은 `s1-v2`와 같은 20분으로 뒀다.
- **`max_hours`를 8로 올리고 띄운다.** 기본값 6시간은 켜진 때부터 세는데, 결과를 받을 때까지 긴 쪽으로 5시간 45분이라 여유가 15분뿐이다.
- **두 버전을 다 할지는 첫 `check`의 속도로 정한다.** 레코드당 7초 이하면 둘 다 하고, 7초를 넘고 8초 이하면 `s1-v2`만 한다. 8초로 둘 다 돌리면 긴 쪽으로 8시간을 몇 분 넘어, 자동 정지에 걸려 둘째 학습이 중간에 꺼질 수 있다(계산).
- 7초 이하면 남은 세 단계를 한 번에 건다. 앞의 것이 실패하면 다음으로 가지 않고 30분 뒤 서버가 꺼진다.

  ```sh
  systemd-run --unit=round --collect bash -c 'cd /opt/defenseloop/training && bash gpu-round.sh full s1-v2 && bash gpu-round.sh check s1-v3 && bash gpu-round.sh full s1-v3'
  ```

### 1. 띄우기

1. `terraform.tfvars.example`을 `terraform.tfvars`로 복사해 계정 ID와 커밋을 넣는다. 두 버전을 학습하면 `max_hours = 8`도 한 줄 넣는다. 이 파일은 git에 올라가지 않는다.
2. `aws login --profile defenseloop`
3. `just aws-plan gpu-standalone`. 추가 9, 변경 0, 삭제 0이어야 한다.
4. 사람이 plan을 검토하고 적용한다.

   ```sh
   cd infra/terraform/gpu-standalone
   AWS_PROFILE=defenseloop terraform apply gpu-standalone.tfplan
   ```

`InsufficientInstanceCapacity`가 나오면 재고가 없는 것이다. 이때는 서버가 없으므로 GPU 요금도 없다. 오류는 1분 안팎에 나온다(계산). Terraform이 이 오류를 10번까지 다시 시도하고, 그동안은 `Still creating`만 보인다. AWS는 [몇 분 뒤에 다시 하거나, 가용 영역을 정하지 말거나, 다른 종류로 바꾸라고 한다](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/troubleshooting-launch.html). plan부터 다시 만든다. 먼저 만들어진 것이 있어 "추가" 수는 9보다 적다.

```sh
TF_VAR_instance_type=g6.2xlarge just aws-plan gpu-standalone   # 그다음은 g5.xlarge
```

### 2. 준비 기다리기

이 명령은 Git Bash가 아니라 PowerShell에서 돌린다. Session Manager 플러그인은 Windows에서 [PowerShell과 명령 프롬프트만 지원한다](https://docs.aws.amazon.com/systems-manager/latest/userguide/install-plugin-windows.html).

```powershell
aws ssm start-session --profile defenseloop --region ap-northeast-2 --target <instance_id>
```

`instance_id`는 `terraform output`에 나온다. 붙으면 서버에서 돌린다.

```sh
sudo -i
cloud-init status --wait                     # done이면 준비가 끝난 것이다
tail -n 30 /var/log/cloud-init-output.log    # 맨 끝이 "준비가 끝났다."
```

SSM 세션은 [20분 동안 입력이 없으면 끊긴다](https://docs.aws.amazon.com/systems-manager/latest/userguide/session-preferences-timeout.html). 준비는 서버가 혼자 하므로 끊겨도 계속된다. 다시 붙어 같은 명령을 돌리면 된다. 아래 단계도 systemd가 돌려 멈추지 않는다. 다시 붙어 `journalctl -fu round`로 본다.

### 3. `check`

```sh
systemd-run --unit=round --collect bash /opt/defenseloop/training/gpu-round.sh check s1-v2
journalctl -fu round
```

레코드 8건으로 40 step을 학습하고, 어댑터를 새 프로세스에서 다시 로드하고, vLLM에 올려 한 번 묻는다. 학습 코드가 Linux에서 도는지, 4B를 4비트 양자화 없이 학습할 수 있는지를 여기서 본다. "모두 통과했다."로 끝나야 하고, 그 앞줄에 레코드당 학습 시간이 나온다. 예측은 3.5~5초다. 8초면 `full`의 학습만 약 170분이라, 넘으면 멈추고 다시 계산한다. 두 버전을 학습할 때의 기준은 [위](#두-버전을-모두-학습할-때)에 있다.

통과하지 않으면 4단계는 시작하지 않는다. 통과한 뒤에 코드나 레코드를 바꿔도 다시 통과해야 한다.

### 4. `full`

`s1-v2`는 데이터 버전이다(`training/` 아래의 폴더 이름). 같은 버전의 `check`를 통과해야 시작한다. 내보낸 데이터와 폴더의 버전이 다르면 스크립트가 멈춘다.

```sh
systemd-run --unit=round --collect bash /opt/defenseloop/training/gpu-round.sh full s1-v2
journalctl -fu round
```

step마다 training loss가, epoch마다 validation loss가 나온다. 설정과 통과 기준은 [`run-lora-gpu`](../../../experiments/run-lora-gpu/README.md)에 있다.

### 5. 결과 내려받기

단계가 끝날 때마다, 실패했어도, 서버가 결과를 S3에 올린다. PC에서 저장소 밖의 폴더로 받는다. 버킷 이름은 `terraform output`에 나온다.

```sh
aws s3 sync s3://<bucket>/ <저장소 밖의 폴더> --profile defenseloop --region ap-northeast-2
```

`full-<버전>-<시각>` 폴더에 아래가 모두 있는지 본다.

- `adapter/adapter_model.safetensors`(약 0.13GB, 계산), `adapter/adapter_config.json`
- `train.json`(학습 기록. MLflow에 적을 때 읽는다), `result.json`(학습 기록과 판정), `vllm.json`과 `vllm.log`(vLLM 확인), `log.txt`(전체 출력), `gpu.csv`(5초마다의 GPU 사용량), `records.jsonl`

MLflow에 적는다. 서버를 띄우지 않고 이 PC의 SQLite 파일에 쓴다.

```sh
just training-record <받은 폴더>/full-<버전>-<시각> <저장소 밖의 MLflow 폴더>
```

보려면 그 폴더에서 `uvx mlflow==3.19.0 ui --backend-store-uri sqlite:///mlflow.db`를 돌린다. 어댑터는 커밋하지 않는다. `result.json`, `vllm.json`, `gpu.csv`는 `experiments/run-lora-gpu/results/`에 단계와 버전을 앞에 붙여 옮긴다(예: `full-s1-v2-result.json`). 이름이 같아 그냥 옮기면 서로 덮어쓴다.

### 6. 지우기

8단계에서 이 서버를 이어 쓸 때는 지우지 않고 꺼 둔다. 새 서버에는 어댑터를 다시 보내야 하는데, 서버의 역할은 S3에 올리기만 할 수 있어 presigned URL로 받아야 한다. 입력 파일은 그렇게 받아 봤고([순서](../../../docs/design/model-release.md#gpu-회차-순서)) 어댑터로는 해 보지 않았다. 꺼 두는 동안 디스크 요금이 하루에 약 0.45 USD 나오고(예측), 다시 켤 때 재고가 없을 수 있다. 결과는 그래도 5단계대로 먼저 받아 둔다. **꺼 둔 동안 Terraform을 적용하지 않는다.** 커밋이나 `max_hours`를 바꿔 적용하면 서버를 지우고 새로 만들어, 디스크의 어댑터도 사라진다.

버킷에 파일이 남아 있으면 `destroy`가 버킷에서 멈춘다. 받지 않은 결과를 지우지 않게 일부러 그렇게 두었다. 받은 것을 확인한 뒤 비운다.

```sh
aws s3 rm s3://<bucket>/ --recursive --profile defenseloop --region ap-northeast-2
cd infra/terraform/gpu-standalone
AWS_PROFILE=defenseloop terraform destroy
cd - && python scripts/aws-leftover-check.py
```

남은 것이 없다고 나와야 끝이다. 켠 시각과 지운 시각을 적고, 40시간에서 뺀다.

## 회차 기록

### 2026-12-28, `s1-v2`와 `s1-v3` 학습

`g6.xlarge`를 `max_hours = 8`로 띄웠고 `ap-northeast-2c`에 떴다. 켜진 시각은 AWS의 인스턴스 기록이고, 단계의 시각은 [`gpu.csv`](../../../experiments/run-lora-gpu/results)의 처음과 끝이다(CSV는 UTC, 표는 KST). 결과는 [실험 문서](../../../experiments/run-lora-gpu/README.md#결과)에 있다.

| 단계          | 시작(KST) | 걸린 시간 | 예측      |
| ------------- | --------- | --------- | --------- |
| 켜짐          | 11:05     |           |           |
| 준비          | 11:05     | 10분      | 15~25분   |
| `check s1-v2` | 11:17     | 14분      | 10~15분   |
| `full s1-v2`  | 11:37     | 121분     | 95~125분  |
| `check s1-v3` | 13:38     | 8분       | 10~15분   |
| `full s1-v3`  | 13:46     | 154분     | 115~160분 |
| 네 단계 끝    | 16:20     |           |           |

- 켜진 때부터 네 단계가 끝날 때까지 5시간 15분, 5.3 USD다(단가로 계산. 청구서로 확인한 값이 아니다).
- 끝난 뒤의 30분 자동 정지는 16:43에 취소하고 켜 뒀다. 켜진 지 8시간이 되면 꺼지는 타이머는 그대로 뒀다.
- 17:14쯤 사람이 서버에서 끄는 명령을 넣었고, 17:19:50에 AWS에서 `stopped`인 것을 봤다. 켜져 있던 시간은 6시간 8~14분, 6.2 USD다(단가로 계산). 40시간 상한에서 33시간 50분쯤 남았다.
- 준비에 걸린 시간은 서버 화면에서 봤고 파일로 남기지 않았다.
- **처음 적어 둔 규칙을 바꿔서 했다.** 원래는 `full s1-v2`에 실제로 걸린 시간을 보고 둘째 학습을 정하기로 했다. 서버를 켜기 전에 7초 기준을 정했고, 첫 `check`가 레코드당 5.6초라 남은 세 단계를 한 번에 걸었다. 위의 두 버전 부분도 여기에 맞춰 고쳤다.
- 서버는 8단계에서 이어 쓰려고 지우지 않았다. 꺼도 지울 때까지 디스크 요금은 나온다.
- 고친 코드는 없다. 네 단계 모두 커밋 `6c62f50`으로 돌았다.

### 2026-12-29, A4·A5 비교

학습에 쓴 서버를 다시 켜서 이어 썼다. 단계의 시작과 끝은 `gpu-compare.sh`가 적은 `log.txt`와 S3에 올라간 시각이다. 결과는 [비교 문서](../../../experiments/run-a4-a5-gpu/README.md#결과)에 있다.

| 단계         | 시작(KST) | 걸린 시간  | 예측       |
| ------------ | --------- | ---------- | ---------- |
| 켜짐         | 15:20     |            |            |
| `validation` | 15:22     | 2시간 12분 | 2시간 35분 |
| `final`      | 17:38     | 1시간 30분 | 1시간 45분 |
| `external`   | 19:32     | 47분       | 1시간      |
| 꺼짐         | 20:49     |            |            |

- 켜져 있던 시간은 약 5시간 29분, 5.6 USD다(단가로 계산. 청구서로 확인한 값이 아니다). 꺼진 시각은 자동 정지가 예약된 시각이고, 20:55쯤 AWS에서 `stopped`인 것을 봤다. 40시간 상한에서 약 28시간 20분 남았다.
- 두 버전의 어댑터는 디스크에 남아 있어 다시 보내지 않았다. NVIDIA 드라이버 버전은 회차 내내 같았다.
- `external` 입력은 S3의 presigned URL로 받았다. 올려 둔 `external-inputs/external.jsonl`은 버킷을 비울 때 함께 지운다.
- `final`이 끝난 뒤의 30분 자동 정지는 취소하고 `external`을 이어 돌렸다. `external` 뒤의 자동 정지는 그대로 둬서 스스로 꺼졌다.
- 결과를 PC로 받아 판정과 점수가 서버의 것과 같은 것을 확인했다. **서버와 버킷은 아직 지우지 않았다.** 지울 때까지 디스크 요금이 하루에 약 0.45 USD 나온다(예측).

### 2026-12-30, 학습한 레코드 다시 묻기

같은 서버를 다시 켜서 줄이지 않은 모델에 학습한 레코드를 물었다. 학습은 하지 않았다. 결과는 [원인을 찾은 기록](../../../experiments/probe-attack-or-benign/README.md#결과)에 있다.

| 단계                      | 시작(KST) | 걸린 시간 | 예측    |
| ------------------------- | --------- | --------- | ------- |
| 켜짐                      | 10:47     |           |         |
| 스크립트 시작, vLLM 띄움  | 10:48     | 3분       |         |
| 968번 물음                | 10:51     | 14분      | 31분    |
| S3에 올림, 자동 정지 예약 | 11:05     | 5분       |         |
| 꺼짐                      | 11:10     |           | 50분 뒤 |

- 켜져 있던 시간은 약 24분, 0.4 USD다(단가로 계산. 청구서로 확인한 값이 아니다). 꺼진 시각은 자동 정지가 예약된 시각이고, 11:18에 AWS에서 `stopped`인 것을 봤다. 40시간 상한에서 약 27시간 55분 남았다.
- NVIDIA 드라이버, 이미지, 인자, 어댑터의 sha256이 비교 때와 같다.
- S3의 파일 232개가 모두 PC에도 있는 것을 해시로 확인했다.

### 2026-12-31, 재학습 1번

같은 서버를 다시 켜서 `s1-v3`를 6 epoch로 학습하고 물었다. 켜진 시각은 AWS의 인스턴스 기록이고, 단계의 시각은 서버의 로그와 학습 폴더 이름이다. 결과는 [재학습 문서](../../../experiments/run-retrain-gpu/README.md#결과)에 있다.

| 단계               | 시작(KST) | 걸린 시간  | 예측                            |
| ------------------ | --------- | ---------- | ------------------------------- |
| 켜짐               | 14:29     |            |                                 |
| `check s1-v3`      | 14:30     | 9분        |                                 |
| `full s1-v3`       | 14:39     | 4시간 53분 | 학습 4시간 48분                 |
| 묻기(`retrain.sh`) | 19:33     | 1시간 13분 | 묻기 1시간 12분(vLLM 로드 제외) |
| 꺼짐               | 20:51     |            |                                 |

- 켜져 있던 시간은 약 6시간 23분, 6.5 USD다(단가로 계산. 청구서로 확인한 값이 아니다). 꺼진 시각은 자동 정지가 예약된 시각이고, 그 뒤 AWS에서 `stopped`인 것을 봤다. 40시간 상한에서 약 21시간 32분 남았다.
- NVIDIA 드라이버(620.70.10), vLLM 이미지와 인자가 8단계 비교 때와 같다. 어댑터를 올리는 인자(`--enable-lora`부터)는 어댑터 수가 달라 다르다.
- `check`는 종료 코드 0으로 끝났다(`&&`로 이어 둔 `full`이 시작됐다). S3 폴더는 학습(`full-s1-v3-*`)과 묻기(`retrain-s1-v3-*`)만 PC로 받았고, 학습 폴더에서도 어댑터 가중치는 받지 않았다. 가중치(최종과 epoch마다, 7개, 하나에 132,187,888바이트)는 서버 디스크와 S3의 `full-s1-v3-20261231T053945Z/`에 있다. **버킷을 비우거나 서버를 지우기 전에 PC로 받는다.** 받지 않으면 다시 학습해야 한다.

### 2027-01-01, 재학습 2번

같은 서버를 다시 켜서 `s1-v4`를 6 epoch로 학습하고 물었다. 켜진 시각은 AWS의 인스턴스 기록이고, 단계의 시각은 서버의 로그와 학습 폴더 이름이다. 결과는 [재학습 문서](../../../experiments/run-retrain-gpu/README.md#2번-s1-v4를-6-epoch)에 있다.

| 단계               | 시작(KST)     | 걸린 시간  | 예측                            |
| ------------------ | ------------- | ---------- | ------------------------------- |
| 켜짐               | 19:58         |            |                                 |
| `check s1-v4`      | 19:59         | 9분        |                                 |
| `full s1-v4`       | 20:08         | 6시간 8분  | 학습 5시간 53분                 |
| 묻기(`retrain.sh`) | 다음 날 02:16 | 1시간 19분 | 묻기 1시간 17분(vLLM 로드 제외) |
| 꺼짐               | 다음 날 03:40 |            |                                 |

- 켜져 있던 시간은 약 7시간 43분, 7.8 USD다(단가로 계산. 청구서로 확인한 값이 아니다). 꺼진 시각은 자동 정지가 예약된 시각이고, 그 뒤 AWS에서 `stopped`인 것을 봤다. 40시간 상한에서 약 13시간 49분 남았다.
- 묻기는 켠 지 457분에 끝났다. `max_hours = 8`에서 묻기를 멈추는 460분까지 3분 남았다. 학습할 레코드가 더 늘면 이 상한으로는 한 번에 끝나지 않을 수 있다(예측).
- NVIDIA 드라이버(620.70.10), vLLM 이미지와 인자가 8단계 비교와 1번 때와 같다. 어댑터를 올리는 인자(`--enable-lora`부터)는 다르다.
- 세 단계가 모두 종료 코드 0으로 끝났다. 묻기(`retrain-s1-v4-*`) 폴더는 PC로 모두 받았고, 학습(`full-s1-v4-*`) 폴더에서는 `result.json`, `vllm.json`, `gpu.csv`를 받아 저장소에 넣었다. 로그는 종료 코드와 드라이버를 보려고 읽기만 했고, 가중치는 받지 않았다. 가중치(최종과 epoch마다, 7개, 하나에 132,187,888바이트)는 서버 디스크와 S3의 `full-s1-v4-20270101T110826Z/`에 있다. **버킷을 비우거나 서버를 지우기 전에 1번의 가중치와 함께 PC로 받는다.** 받지 않으면 다시 학습해야 한다.

## 고친 코드로 다시

`check`에서 멈췄고 고칠 곳이 분명할 때만 한다. 고친 커밋을 GitHub의 브랜치에 올리고 서버에서 받는다.

```sh
cd /opt/defenseloop && git fetch origin <커밋> && git checkout --detach <커밋>
```

그리고 3단계부터 다시 한다. `terraform.tfvars`의 커밋이나 `max_hours`를 바꿔 적용하면 서버를 지우고 새로 만들어 준비 시간을 다시 쓴다.

자동 정지로 꺼졌으면 `aws ec2 start-instances`로 다시 켠다(사람이 한다). 디스크에 받아 둔 것은 남아 있다. 이때도 재고가 없으면 켜지지 않는다.

## 확인하지 못한 것

- 다음에도 서울에 재고가 있는지. 2026-12-28에는 `g6.xlarge`가 떴다. 2026-12-27에 조회한 것은 세 종류 모두 서울의 2a, 2c, 2d에서 제공된다는 것까지다. G·VT 쿼터는 8 vCPU라 셋 가운데 어느 것이든 한 대는 띄울 수 있다.
- `gpu-round.sh`가 도중에 실패했을 때의 동작. 서버에서는 네 단계가 모두 성공했고, 멈추는 것은 가짜 명령으로만 봤다.
- 지우는 것(`destroy`)과 남은 리소스 확인.
- AMI에 AWS CLI가 들어 있는지. S3에 올라갔으므로 서버에는 있었지만, 원래 있던 것인지 새로 깔린 것인지는 보지 않았다. 없으면 [snap으로 설치하게](https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html) 했다.
