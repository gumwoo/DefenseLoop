# gpu-standalone

개발계획 7단계의 GPU 학습 회차와 8단계의 A4·A5 비교에서 쓰는 GPU 서버 한 대다. **아직 띄운 적이 없다.** 2026-12-27에 `terraform plan`까지만 했다(추가 9). 아래의 시간과 비용은 모두 예측이다.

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

7~8단계를 합친 상한은 GPU 40시간이다. 레코드 한 판을 학습하는 회차는 약 3시간으로 예측하고 6시간을 넘기지 않는다. 두 판을 함께 학습하면 더 걸린다([아래](#두-판을-모두-학습할-때)).

## 켜기 전 확인

- [ ] 학습 레코드가 확정됐다. 모델에게 묻는 형식을 바꾸면 레코드를 다시 만들어야 하므로 그 뒤에 켠다.
- [x] [노트북의 4B 확인](../../../experiments/run-qlora-local/README.md)을 통과했다. 서버에서 쓸 학습 코드로 돌린다. 2026-12-28에 커밋 `4e19564`로 돌렸다.
- [ ] 이 폴더, `training/`, 레코드가 모두 든 커밋이 GitHub에 있다. 서버는 그 커밋을 받아 쓴다.
- [ ] `just training-check`가 통과한다.
- [ ] `python scripts/aws-leftover-check.py`에 남은 것이 없다.
- [ ] Session Manager 플러그인이 있다(`session-manager-plugin --version`).
- [ ] 앞으로 4시간쯤 볼 수 있다. 두 판을 학습하면 7시간쯤이다.

## 회차 순서표

명령은 저장소 루트의 Git Bash에서 돌린다. `apply`, `destroy`, S3 비우기는 사람이 한다.

| 단계                         | 시간(예측) | 누적 비용(예측, `g6.xlarge`) | 멈출 조건                                           |
| ---------------------------- | ---------- | ---------------------------- | --------------------------------------------------- |
| 1. 띄우기                    | 5분        | 0.1 USD                      | plan이 "추가 9"가 아니다. 세 종류 모두 재고가 없다  |
| 2. 준비 기다리기             | 15~25분    | 0.5 USD                      | `error`로 끝난다. 45분이 지나도 안 끝난다           |
| 3. 짧은 확인(8건, 40걸음)    | 10~15분    | 0.8 USD                      | 하나라도 실패한다. 한 건에 8초가 넘는다             |
| 4. 본 학습과 vLLM 확인       | 95~125분   | 2.9 USD                      | 하나라도 실패한다. 손실이 NaN이면 스크립트가 멈춘다 |
| 5. 결과 내려받기             | 5분        | 3.0 USD                      | 아래의 파일이 다 없으면 지우지 않는다               |
| 6. 지우기와 남은 리소스 확인 | 10분       | 3.1 USD                      | 남은 것이 없다고 나올 때까지 끝난 것이 아니다       |

누적 비용은 시간을 긴 쪽으로 잡아 더했다. 멈춘다는 것은 다음 단계로 가지 않고, 기록을 받고, 서버를 지운다는 뜻이다. 원인이 뻔하면 30분까지는 켠 채로 고친다("고친 코드로 다시"). 넘으면 지우고 PC에서 고친다.

### 두 판을 모두 학습할 때

표는 `s1-v2` 한 판의 것이다. [`s1-v3`](../../../training/s1-v3/README.md)까지 한 회차에 학습할지는 아직 정하지 않았다. 한다면 `s1-v2`로 3~4단계를 끝낸 뒤 판 이름만 바꿔 3~4단계를 되풀이한다. 짧은 확인도 판마다 통과해야 한다. 앞 단계가 끝나고 30분 안에 다음 단계를 시작하지 않으면 서버가 꺼진다.

| 더하는 단계                   | 시간(예측) |
| ----------------------------- | ---------- |
| `s1-v3`의 짧은 확인           | 10~15분    |
| `s1-v3`의 본 학습과 vLLM 확인 | 115~160분  |

- 회차 전체는 4시간 25분~6시간, 긴 쪽으로 6.1 USD다(예측, `g6.xlarge`). 학습 건수(548건)에 `s1-v2`와 같은 한 건 3.5~5초를 곱하고, 학습 말고 드는 시간은 `s1-v2`와 같은 20분으로 뒀다.
- **`max_hours`를 8로 올리고 띄운다.** 기본값 6시간은 켜진 때부터 세는데, 결과를 받을 때까지 긴 쪽으로 5시간 45분이라 여유가 15분뿐이다. 위의 6시간 상한도 이때는 다시 정해야 한다.
- `s1-v2`의 본 학습에서 실제로 걸린 시간으로 둘째 학습의 시간을 다시 계산하고 시작한다. 남은 시간이 모자라면 `s1-v2`의 결과만 받고 지운다.

### 1. 띄우기

1. `terraform.tfvars.example`을 `terraform.tfvars`로 복사해 계정 ID와 커밋을 넣는다. 두 판을 학습하면 `max_hours = 8`도 한 줄 넣는다. 이 파일은 git에 올라가지 않는다.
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

```sh
aws ssm start-session --profile defenseloop --region ap-northeast-2 --target <instance_id>
```

`instance_id`는 `terraform output`에 나온다. 붙으면 서버에서 돌린다.

```sh
sudo -i
cloud-init status --wait                     # done이면 준비가 끝난 것이다
tail -n 30 /var/log/cloud-init-output.log    # 맨 끝이 "준비가 끝났다."
```

SSM 세션은 [20분 동안 입력이 없으면 끊긴다](https://docs.aws.amazon.com/systems-manager/latest/userguide/session-preferences-timeout.html). 준비는 서버가 혼자 하므로 끊겨도 계속된다. 다시 붙어 같은 명령을 돌리면 된다. 아래 단계도 systemd가 돌려 멈추지 않는다. 다시 붙어 `journalctl -fu round`로 본다.

### 3. 짧은 확인

```sh
systemd-run --unit=round --collect bash /opt/defenseloop/training/gpu-round.sh check s1-v2
journalctl -fu round
```

레코드 8건으로 40걸음을 학습하고, 어댑터를 새 프로세스에서 다시 부르고, vLLM에 올려 한 번 묻는다. 학습 코드가 Linux에서 도는 것도, 4B를 4비트로 줄이지 않고 학습하는 것도 여기가 처음이다. "모두 통과했다."로 끝나야 하고, 그 앞줄에 한 건에 걸린 시간이 나온다. 예측은 3.5~5초다. 8초면 본 학습의 학습만 약 170분이라, 넘으면 멈추고 다시 계산한다.

통과하지 않으면 4단계는 시작하지 않는다. 통과한 뒤에 코드나 레코드를 바꿔도 다시 통과해야 한다.

### 4. 본 학습

`s1-v2`는 레코드의 판이다(`training/` 아래의 폴더 이름). 같은 판의 짧은 확인을 통과해야 시작한다. 내보낸 데이터와 폴더가 서로 다른 판이면 스크립트가 멈춘다.

```sh
systemd-run --unit=round --collect bash /opt/defenseloop/training/gpu-round.sh full s1-v2
journalctl -fu round
```

걸음마다 손실이, 에폭마다 검증 손실이 나온다. 설정과 통과 기준은 [`run-lora-gpu`](../../../experiments/run-lora-gpu/README.md)에 있다.

### 5. 결과 내려받기

단계가 끝날 때마다, 실패했어도, 서버가 결과를 S3에 올린다. PC에서 저장소 밖의 폴더로 받는다. 버킷 이름은 `terraform output`에 나온다.

```sh
aws s3 sync s3://<bucket>/ <저장소 밖의 폴더> --profile defenseloop --region ap-northeast-2
```

`full-<판>-<시각>` 폴더에 아래가 모두 있는지 본다.

- `adapter/adapter_model.safetensors`(약 0.13GB, 계산), `adapter/adapter_config.json`
- `result.json`(학습 기록과 판정), `vllm.json`과 `vllm.log`(vLLM 확인), `log.txt`(전체 출력), `gpu.csv`(5초마다의 GPU 사용량), `records.jsonl`

MLflow에 적는다. 서버를 띄우지 않고 이 PC의 SQLite 파일에 쓴다.

```sh
just training-record <받은 폴더>/full-<판>-<시각> <저장소 밖의 MLflow 폴더>
```

보려면 그 폴더에서 `uvx mlflow==3.19.0 ui --backend-store-uri sqlite:///mlflow.db`를 돌린다. 어댑터는 커밋하지 않는다. `result.json`과 `vllm.json`은 `experiments/run-lora-gpu/results/`에 옮긴다.

### 6. 지우기

버킷에 파일이 남아 있으면 `destroy`가 버킷에서 멈춘다. 받지 않은 결과를 지우지 않게 일부러 그렇게 두었다. 받은 것을 확인한 뒤 비운다.

```sh
aws s3 rm s3://<bucket>/ --recursive --profile defenseloop --region ap-northeast-2
cd infra/terraform/gpu-standalone
AWS_PROFILE=defenseloop terraform destroy
cd - && python scripts/aws-leftover-check.py
```

남은 것이 없다고 나와야 끝이다. 켠 시각과 지운 시각을 적고, 40시간에서 뺀다.

## 고친 코드로 다시

짧은 확인에서 멈췄고 고칠 곳이 분명할 때만 한다. 고친 커밋을 GitHub의 브랜치에 올리고 서버에서 받는다.

```sh
cd /opt/defenseloop && git fetch origin <커밋> && git checkout --detach <커밋>
```

그리고 3단계부터 다시 한다. `terraform.tfvars`의 커밋을 바꿔 적용하면 서버를 지우고 새로 만들어 준비 시간을 다시 쓴다.

자동 정지로 꺼졌으면 `aws ec2 start-instances`로 다시 켠다(사람이 한다). 디스크에 받아 둔 것은 남아 있다. 이때도 재고가 없으면 켜지지 않는다.

## 확인하지 못한 것

- 서울에 재고가 있는지. 띄워 봐야 안다. 2026-12-27에 조회한 것은 세 종류 모두 서울의 2a, 2c, 2d에서 제공된다는 것까지다. G·VT 쿼터는 8 vCPU라 셋 가운데 어느 것이든 한 대는 띄울 수 있다.
- `user_data`와 `gpu-round.sh`가 서버에서 끝까지 도는지. `user_data`는 문법만 봤다. `gpu-round.sh`는 학습, GPU, S3, 종료 명령을 가짜로 바꿔 멈추고 이어지는 순서만 봤다.
- AMI에 AWS CLI가 들어 있는지. AWS의 릴리스 노트에서 찾지 못해, 없으면 [snap으로 설치하게](https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html) 했다.
