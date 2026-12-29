# GPU 서버에서 bf16 LoRA 학습

Qwen3-4B-Instruct-2507을 학습 레코드([`s1-v2`](../../training/s1-v2/README.md), [`s1-v3`](../../training/s1-v3/README.md))로 LoRA 학습하고, 어댑터를 vLLM에 올린다. **2026-12-28에 두 버전을 모두 학습했고 기준을 전부 통과했다([결과](#결과)).** 아래 기준과 예측은 학습 전에 정했고 값을 고치지 않았다. 서버를 띄우고 지우는 순서는 [gpu-standalone](../../infra/terraform/gpu-standalone/README.md)에 있다.

여기서는 학습이 됐는지와 vLLM에 올라가는지만 본다. A5가 A4보다 나은지는 [8단계](../run-a4-a5-gpu/README.md#결과)에서 같은 서버 설정으로 비교했다. 정답 세트의 test와 hold-out은 열지 않는다.

## 두 단계로 나눠 실행한다

| 단계    | 레코드                        | 설정                                                                                      | 보는 것                                         |
| ------- | ----------------------------- | ----------------------------------------------------------------------------------------- | ----------------------------------------------- |
| `check` | 8건                           | 5 epoch, batch 1, 40 step, learning rate 2e-4 고정                                        | Linux와 실제 모델에서 학습, 저장, 로드가 되는지 |
| `full`  | 전부. 약 10%는 validation set | 3 epoch, gradient accumulation 8, warmup 10%로 2e-4까지 올린 뒤 linear decay로 0까지 내림 | A5로 쓸 어댑터                                  |

`check`의 step 수와 기준은 [개인 PC의 확인](../run-qlora-local/README.md)과 같다. 다른 점은 4비트가 아니라 bf16이라는 것과 vLLM에 올려 보는 것이다. `check`를 통과한 코드와 데이터로만 `full`을 시작한다. 데이터 버전마다 두 단계를 따로 거쳤다.

서버를 띄우기 전에 두 단계가 끝까지 도는지 데스크톱에서 0.6B로 확인했다(2026-12-27). 입력을 1,000토큰쯤으로 줄인 레코드 24건을 썼고, 이 GPU가 지원하지 않는 bf16 연산 하나는 fp32로 바꿔 돌렸다. 코드의 오류를 찾는 시험이라 기록은 남기지 않았고, Linux나 4B에서 돈다는 뜻은 아니다.

## 설정과 이유

- **정밀도**: bf16이고 4비트 양자화를 쓰지 않는다. 서빙도 bf16이다([근거 문서 5-4](../../docs/planning/DefenseLoop_기술선택_근거.md)). 어댑터는 fp32로 학습하고 저장한다(TRL의 기본).
- **r 16, alpha 32, dropout 0**: Unsloth는 [r 16이나 32, alpha는 r이나 그 두 배](https://unsloth.ai/docs/get-started/fine-tuning-llms-guide/lora-hyperparameters-guide)를 권한다. 16은 vLLM의 [`max_lora_rank`](https://github.com/vllm-project/vllm/blob/v0.35.0/vllm/config/lora.py) 기본값이기도 하다.
- **target modules**: linear layer 7종 모두. Thinking Machines의 [실험](https://thinkingmachines.ai/blog/lora/)이 모든 layer에 붙이기를 권한다.
- **learning rate 2e-4**: Unsloth의 시작값이다. warmup은 Unsloth가 전체 step의 5~10%를 권한다.
- **3 epoch**: Unsloth는 1~3을 권한다. epoch마다 validation loss를 재고 가장 낮은 epoch의 어댑터를 쓴다.
- **gradient accumulation 8**: batch 1로 계산해 VRAM을 아낀다. effective batch size는 Unsloth가 4~16, [TRL](https://huggingface.co/docs/trl/main/en/lora_without_regret)이 32 미만을 권한다. 1 epoch은 426건(`s1-v2`)이면 54 step, 548건(`s1-v3`)이면 69 step이다.

이만한 크기의 데이터에 맞춘 값은 찾지 못했다. 일반적인 권장값에서 출발하고, hyperparameter tuning은 하지 않는다.

## validation set

레코드의 `group` 단위로 나눠, 한 그룹이 train과 validation 양쪽에 들어가지 않게 한다. 비슷한 요청이 양쪽에 있으면 외운 것도 맞힌 것으로 보이기 때문이다(data leakage). 그룹을 이름의 해시 순서로 보면서 10%를 넘지 않는 만큼 담는다. 스크립트가 정하므로 결과를 보고 바꿀 수 없다.

| 그룹                                           | `s1-v2` | `s1-v3` |
| ---------------------------------------------- | ------- | ------- |
| `benign @ POST /profile`                       | 20      | 20      |
| `xss @ POST /api/Feedbacks comment`            | 16      | 16      |
| `benign @ GET /redirect`                       | 7       | 7       |
| `traversal @ GET /redirect to`                 | 4       | train   |
| `nosqli @ POST /rest/products/reviews id`      | train   | 8       |
| 새 유형 5그룹(RFI 4, 민감 파일 4, 정적 파일 2) | 없음    | 10      |
| validation 합계                                | 47      | 61      |
| train 합계                                     | 426     | 548     |

- 두 버전 모두 정답의 대응 네 종류가 validation set에 들어 있다(테스트가 지킨다).
- 그룹이 33개에서 77개로 늘어 validation에 들어가는 그룹이 달라졌다. 앞의 473건 가운데 8건은 `s1-v3`에서 train에 들어가지 않고, 4건은 `s1-v3`에서만 들어간다. 그래서 두 어댑터의 차이가 모두 더한 유형 때문이라고 할 수 없고, 두 버전의 validation loss도 서로 비교하지 않는다. 나누는 규칙은 결과를 보기 전에 정한 것이라 바꾸지 않았다.
- 민감 파일 경로는 경로마다 그룹이 하나라, validation의 `/.env.production`과 거의 같은 `/shop/.env.production`이 train에 있다.
- 그룹이 몇 개 되지 않아 validation loss는 epoch을 고르고 학습이 망가졌는지 보는 데만 쓴다. 성능으로 적지 않는다.

## 통과 기준

`check`는 [개인 PC의 기준](../run-qlora-local/README.md#통과-기준) 9개에 vLLM 확인을 더한다. 어댑터 설정은 배포하는 vLLM 0.35.0 기준으로 본다. `full`은 loss 기준만 바꾼다.

| 항목                        | 통과                                                                                |
| --------------------------- | ----------------------------------------------------------------------------------- |
| loss(`full`)                | 가장 낮은 epoch의 validation loss가 학습 전보다 낮다                                |
| vLLM: 로드                  | `/v1/models`에 base model과 어댑터가 모두 있다                                      |
| vLLM: 어댑터의 응답         | 응답이 끝까지 나오고, 정답과 필드가 같은 JSON이다. 출력 형식을 강제하지 않고 묻는다 |
| vLLM: 어댑터 적용           | 같은 입력에 base model과 다른 응답을 한다                                           |
| vLLM: 학습 환경과 같은 응답 | 학습 환경(PEFT)에서 생성한 응답과 글자까지 같다                                     |

- 마지막 항목은 정답의 모든 토큰이 확률 0.7을 넘을 때만 판정한다. 그보다 낮으면 부동소수점 연산 순서의 작은 차이로도 토큰 하나가 바뀔 수 있어, 같은지를 `vllm.json`에 적기만 한다. 데스크톱의 0.6B 확인은 최저 토큰 확률이 0.76이었다([원자료](../run-qlora-local/results/desktop-0.6b.json)). `full`은 학습하지 않은 validation 레코드로 물으므로 대개 적기만 한다.
- 정답이 300토큰을 넘는 레코드가 있으면 학습을 시작하지 않는다. 생성 한도(max tokens)가 300이라 끝까지 답하지 못한다.

## 예측

학습 전에 계산한 값이다. 실측값은 [결과](#결과)에 있다.

- VRAM: PyTorch 할당 10.6GB에 CUDA와 메모리 단편화(0.7GB로 가정)를 더해 11.3GB. GPU는 24.0GB다. 모델 8.0GB, LoRA와 gradient와 Adam 0.5GB, gradient checkpointing이 저장하는 layer 입력 1.0GB, layer 하나를 다시 계산할 때 1.0GB를 더했다. `s1-v1`의 가장 긴 레코드(5,577토큰) 기준이다. `s1-v2`와 `s1-v3`는 둘 다 5,501토큰이라 조금 덜 든다. 같은 계산이 데스크톱의 0.6B에서는 2.4GB였고 [실측은 2.35GB](../run-qlora-local/README.md#결과-데스크톱-06b)였다.
- 시간: 레코드당 3.5~5초. 3 epoch이면 `s1-v2`(426건)는 75~106분, `s1-v3`(548건)는 96~137분이다. L4의 121 TFLOPS에서 25~35%가 나온다고 가정했다. 이 비율에는 근거가 없어 `check`에서 재고 다시 계산한다.

## 결과

2026-12-28에 `g6.xlarge`(NVIDIA L4) 한 대에서 `check s1-v2`, `full s1-v2`, `check s1-v3`, `full s1-v3` 순으로 돌렸다. 네 번 모두 커밋 `6c62f50`이고, 중간에 멈추거나 다시 돌린 것은 없다. 원자료는 [`results/`](results)에 단계와 버전 이름으로 뒀다. `*-result.json`은 학습 기록과 판정, `*-vllm.json`은 vLLM 확인, `*-gpu.csv`는 GPU 전체 사용량을 5초마다 적은 것이다(시각은 UTC).

| 항목                                        | `s1-v2`                                                            | `s1-v3`                                                            |
| ------------------------------------------- | ------------------------------------------------------------------ | ------------------------------------------------------------------ |
| train / validation 레코드                   | 426 / 47                                                           | 548 / 61                                                           |
| 학습한 파라미터                             | LoRA만(33,030,144개)                                               | 같음                                                               |
| validation loss: 학습 전 → epoch 1 → 2 → 3  | 0.6933 → 0.0055 → 0.0058 → **0.0045**                              | 0.6928 → 0.0049 → 0.0033 → **0.0031**                              |
| 고른 어댑터                                 | epoch 3                                                            | epoch 3                                                            |
| 레코드당 학습 시간(step 시간의 중앙값 ÷ 8)  | 5.27초                                                             | 5.25초                                                             |
| 학습 step만 더한 시간                       | 162 step, 112분                                                    | 207 step, 144분                                                    |
| 단계 전체(validation, 다시 로드, vLLM 포함) | 121분                                                              | 154분                                                              |
| 학습 중 PyTorch peak(allocated / reserved)  | 11.03GB / 12.02GB                                                  | 11.03GB / 12.11GB                                                  |
| 학습 중 GPU 전체 peak                       | 12.28GB(11,714MiB)                                                 | 12.38GB(11,802MiB)                                                 |
| 저장한 뒤 다시 로드                         | 토큰 248개의 logprob 차이 0, 같은 응답                             | 같음                                                               |
| vLLM에서 어댑터의 응답                      | 학습 환경의 응답과 글자까지 같음                                   | 같음                                                               |
| 판정                                        | 학습과 로드 9개, vLLM 4개 통과                                     | 학습과 로드 9개, vLLM 5개 통과                                     |
| `adapter_model.safetensors` SHA-256         | `bb4934c16481a0c5a5b7187a363ceb8a74d7efd6686ffff67351492b313ef947` | `72a311268751597ee2a97918c6c58344ea181833b166ffe0bc2e59428ed14315` |

![s1-v2와 s1-v3의 training loss와 validation loss](loss.svg)

- 두 버전 모두 training loss가 12~14 step 만에 0.05 아래로 내려갔고 그 뒤로 0.04를 넘지 않았다. validation loss도 함께 내려가, 눈에 띄는 overfitting은 보이지 않는다. 그래프는 [`plot_loss.py`](plot_loss.py)가 `results/`를 읽어 그린다.
- **어느 쪽이 나은지는 여기서 알 수 없다.** validation set이 달라 validation loss끼리 비교하지 않는다. loss가 작은 것도 답의 형식이 서로 비슷해 쉽게 내려가서일 수 있다. 8단계에서는 두 버전에 검증 88건을 묻고, 고른 `s1-v3`에만 처음 보는 사건을 물었다.
- vLLM의 판정 수가 다른 것은 "학습 환경과 같은 응답"을 최저 토큰 확률이 0.7을 넘을 때만 판정하기 때문이다. `s1-v2`는 0.08이라 적기만 했고, `s1-v3`는 0.85라 판정했다. 두 번 모두 validation 레코드로 물었다.
- **학습 환경과 응답이 같다는 것은 정답이라는 뜻이 아니다.** 두 버전에 같은 사건을 물었는데, `s1-v3`의 응답은 정답과 같았고 `s1-v2`의 응답은 달랐다. `s1-v2`는 `wafDecision`을 `unknown`이 아니라 `matched`로 읽어, 사람에게 넘길 사건(`MANUAL_REQUIRED`)에 규칙 차단(`waf-rule-block-v1`)을 골랐다. 한 건이라 어느 쪽이 낫다는 근거는 되지 않는다.
- `check`도 두 버전 모두 통과했다. 레코드당 5.6초(중앙값)였다. 두 `check`는 같은 레코드 8건을 같은 seed로 학습했는데도 마지막 epoch의 평균 loss가 0.006과 0.008, 최저 토큰 확률이 0.75와 0.64로 갈렸다. 데이터 버전의 차이가 아니라 실행할 때마다 생기는 차이다. 8단계에서 두 어댑터의 작은 점수 차이를 볼 때도 이 점을 생각해야 한다.
- 학습 시간은 예측보다 길었다. 레코드당 3.5~5초로 봤는데 5.3초였고, 학습만 보면 `s1-v2`는 75~106분 예측에 112분, `s1-v3`는 96~137분 예측에 144분이다. 단계 전체는 예측한 범위(95~125분, 115~160분) 안에 들었다. 학습 말고 드는 시간을 20분으로 봤는데 9~10분이었기 때문이다.
- VRAM도 예측보다 많이 들었다. PyTorch 할당은 10.6GB로 봤는데 11.03GB였고, GPU 전체는 11.3GB로 봤는데 12.38GB였다. GPU(24.15GB)의 절반쯤이라 문제는 없었다.
- vLLM이 떠 있을 때 GPU 전체 사용량은 21,080MiB(22.10GB)였다. 꼭 필요한 양은 아니다. 모델은 7.7GiB이고, 10.9GiB는 vLLM이 미리 잡은 KV cache다(커밋하지 않은 `vllm.log`의 값). 뜨는 데 처음에는 307초, 그 뒤 세 번은 117~131초 걸렸다. 처음만 오래 걸린 이유는 확인하지 않았다.
- 서버를 켠 때부터 네 단계가 끝날 때까지 5시간 15분이다. 순서와 비용은 [gpu-standalone](../../infra/terraform/gpu-standalone/README.md#회차-기록)에 있다.
- 어댑터는 커밋하지 않고 PC에 받아 뒀다. S3의 파일 56개와 내용이 모두 같은 것을 확인했다. 두 `full`은 PC의 MLflow에도 적었고, 적힌 값이 원자료와 같은 것을 확인했다.

## 내려받는 것

서버가 받는다. 이 PC에는 받지 않는다.

| 것                     | 출처                                                               | 고정한 버전                                                          | 받는 크기 |
| ---------------------- | ------------------------------------------------------------------ | -------------------------------------------------------------------- | --------- |
| 학습 패키지(Linux)     | download.pytorch.org, PyPI                                         | [`uv.lock`](../../training/uv.lock)의 SHA-256                        | 3.2GB     |
| Qwen3-4B-Instruct-2507 | [Hugging Face](https://huggingface.co/Qwen/Qwen3-4B-Instruct-2507) | 리비전 `cdbee75f`, 가중치의 SHA-256                                  | 8.06GB    |
| vLLM 0.35.0 이미지     | Docker Hub `vllm/vllm-openai`                                      | [배포 매니페스트](../../deploy/overlays/aws/vllm.yaml)와 같은 digest | 10.0GB    |

결과를 PC의 MLflow에 적을 때 MLflow 3.19.0과 딸린 패키지 0.16GB를 PyPI에서 받는다. 학습 환경에 함께 넣으면 pyarrow와 python-dateutil의 버전이 내려가 따로 둔다.
