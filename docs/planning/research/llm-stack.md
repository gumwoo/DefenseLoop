# DefenseLoop LLM·ML 계층 기술 조사 (v0.3 근거 자료)

> **결정 기준 안내(2026-12-18 추가)**: 이 문서는 조사 자료다. 최종 기술 선택은 [../DefenseLoop_기술선택_근거.md](../DefenseLoop_기술선택_근거.md)가 단일 기준이며, 이 문서의 "채택" 표기와 다르면 근거 문서를 따른다.

- 조사일: 2026-12-18
- 범위: 추론 서버, 파인튜닝, 베이스 모델, 임베딩·리랭커, 구조화 출력, 평가·안전, 실험 추적, 게이트웨이·관측, EKS GPU
- 표기 규칙
  - 표에는 출처 페이지에서 직접 확인한 사실만 넣었다. 예측이나 의견은 표 밖 본문에 "예측" 또는 "판단"으로 표시했다.
  - "계산값"은 공개된 스펙으로 산술 계산한 값이다. 실측값이 아니다.
  - GitHub 릴리스 페이지에 연도가 표시되지 않은 경우 "(연도 미표기)"로 적었다.
  - 출처를 열어 확인하지 못한 내용은 "미확인"으로 표시했다.

---

## 0. 결론 요약

| 계층 | 채택 | 비교군(대안으로 비교) | 제외 |
|---|---|---|---|
| 추론 서버 | vLLM | SGLang (선택 실험) | TGI, TensorRT-LLM/NIM, Ollama(서버용) |
| 오케스트레이션 | 순수 K8s Deployment | — (KServe·llm-d·production-stack·AIBrix는 참고만) | llm-d (MVP 단계) |
| 파인튜닝 | HF Transformers + PEFT + TRL | Unsloth | torchtune |
| 학습 방식 | bf16 LoRA 기본 + QLoRA 비교 (아래 2장 참조) | — | Qwen3.5 계열 QLoRA |
| 베이스 모델 | Qwen3-4B-Instruct-2507 | Qwen3.5-4B, Gemma 4 E4B, Foundation-Sec-8B(zero-shot 기준선) | EXAONE 4.0(NC), HyperCLOVA X SEED 14B, Llama 3.1 계열(베이스로) |
| 임베딩 | bge-m3 | KURE-v1, Qwen3-Embedding-0.6B | multilingual-e5-large-instruct |
| 리랭커 | 없음으로 시작 | bge-reranker-v2-m3, Qwen3-Reranker-0.6B | — |
| 임베딩 서빙 | HF TEI | vLLM pooling | — |
| 구조화 출력 | vLLM `response_format: json_schema` + Pydantic 검증 | — | Instructor 자동 재시도(측정 왜곡) |
| 평가 | 자체 golden set + pytest, promptfoo | garak, CTIBench(방어 과제만) | 공격 능력 벤치마크 |
| 가드 모델 | 없음 (결정적 validator가 대신함) | — | Llama Guard 4, NeMo Guardrails (MVP) |
| 실험 추적 | MLflow | — | W&B |
| 게이트웨이 | vLLM 앞 리버스 프록시(경로 allowlist) + NetworkPolicy | Envoy AI Gateway (참고만) | LiteLLM proxy |
| LLM 관측 | Prometheus + Grafana (+필요 시 MLflow Tracing) | Arize Phoenix | Langfuse (MVP) |
| GPU 노드 | AL2023 NVIDIA AMI + NVIDIA device plugin + DCGM exporter + Karpenter | Bottlerocket NVIDIA, EKS Auto Mode, NVIDIA DRA driver | NVIDIA GPU Operator |

이 표는 판정 요약이다. 근거는 각 장에 있다.

---

## 1. 추론 서버와 오케스트레이션

### 1-1. 추론 서버

| 후보 | 라이선스 | 최근 릴리스/상태 | 이 프로젝트 적합성 | 판정 |
|---|---|---|---|---|
| vLLM | Apache-2.0 | v0.35.0 (12월 8일, Latest 표시, 연도 미표기). v0.34.0 11월 16일 | OpenAI 호환 API, `--enable-lora`/`--lora-modules`로 기본 모델과 어댑터를 `model` 필드로 구분 서빙, `response_format: json_schema` 구조화 출력, Prometheus `/metrics`(TTFT·ITL·큐 시간·KV cache 사용률). Qwen3(`Qwen3ForCausalLM`)와 Qwen3.5 모두 LoRA ✅ | **채택** |
| SGLang | Apache-2.0 | v1.0.0 (2026-12-04). v1.x부터 호환성 규칙 도입, 폐기된 플래그 제거 등 breaking change | 다중 LoRA(기본 `csgmv` 백엔드), 동적 로드 API는 `--admin-api-key` 필수(보안상 장점), 문법 백엔드 기본 xgrammar | **대안으로 비교** (선택 실험) |
| HF TGI | (README에 표기 없음) | README: "now in maintenance mode". 소규모 버그 수정·문서만 받음. 후속으로 vLLM·SGLang·llama.cpp·MLX 권장 | 신규 기능 없음 | **제외** |
| llama.cpp | MIT | 릴리스 b13435 (12월 17일) | 단일 GPU·CPU용. 운영형 다중 LoRA·Prometheus 기반 비교에는 vLLM보다 근거 자료 부족(미확인) | **참고만** (로컬 개발용) |
| Ollama | MIT | GitHub 페이지에 릴리스 표시 없음 | 저장소 첫 페이지에서 다중 LoRA·JSON schema·Prometheus 언급 없음 | **제외** (서버용) |
| TensorRT-LLM | Apache-2.0 + 일부 디렉터리는 NVIDIA 라이선스 | v1.3.0 (11월 20일), v1.4.0rc7 (12월 15일) | 엔진 빌드 단계가 추가되고 일부 바이너리가 NVIDIA 라이선스 | **제외** |
| NVIDIA NIM | 운영 사용은 NVIDIA AI Enterprise 라이선스 필요 | — | NVAIE 1년 구독 GPU당 $4,500(정가), 클라우드 마켓플레이스 GPU당 시간 $1 + 인스턴스 비용 | **제외** |
| LMDeploy | (미확인) | v0.18.0 (9월 28일, 연도 미표기). Qwen3.5 관련 수정이 계속 들어옴 | 최근 릴리스 노트에 LoRA 항목이 거의 없음 | **참고만** |

**선택 이유 / 제외 이유**

- vLLM 채택 이유
  - 이 프로젝트가 꼭 비교해야 하는 "기본 모델 vs 파인튜닝 어댑터"를 서버 하나에서 `model` 이름만 바꿔 호출할 수 있다. 같은 GPU, 같은 엔진, 같은 프롬프트 조건이 유지되므로 D/E 실험군 비교가 공정해진다.
  - 계획서의 측정 지표(TTFT, 토큰당 시간, 큐 대기)가 `vllm:time_to_first_token_seconds`, `vllm:inter_token_latency_seconds`, `vllm:request_queue_time_seconds`, `vllm:kv_cache_usage_perc`, `vllm:num_requests_waiting`, `vllm:e2e_request_latency_seconds`로 그대로 나온다. LoRA 관련 메트릭은 `vllm:lora_requests_info` 하나뿐이다.
  - KServe, llm-d, production-stack, AIBrix가 모두 vLLM 위에서 동작한다. 나중에 확장할 때 엔진을 바꿀 필요가 없다.
- SGLang을 채택하지 않은 이유
  - 기능 차이로 탈락시킨 것은 아니다. v1.0.0이 2주 전(2026-12-04)에 나왔고 breaking change가 있어서, 10주 일정에서 엔진 두 개를 운영할 이유가 약하다.
  - 시간이 남으면 같은 평가셋·같은 어댑터로 TTFT와 처리량만 비교하는 선택 실험으로 두는 것을 권장한다. "vLLM을 고른 이유"를 숫자로 보여줄 수 있다.
  - SGLang은 LoRA 동적 로드에 별도 admin key를 강제한다. vLLM은 그렇지 않으므로(1-3 참조) 이 차이를 ADR에 기록할 가치가 있다.
- TGI 제외: 공식 README가 maintenance mode를 선언했다. 새로 도입하면 기술 부채가 된다.
- TensorRT-LLM/NIM 제외: 4B 모델 하나를 운영하는 PoC에서 엔진 빌드나 NVAIE 라이선스 비용($4,500/GPU/년 또는 $1/GPU/시간)을 감수할 이유가 없다. 내부망 운영을 강조하는 계획서 방향과도 라이선스 서버/계약 측면에서 마찰이 생긴다.
- llama.cpp/Ollama: 개발자 노트북에서 프롬프트를 빠르게 확인하는 용도로만 둔다. GGUF 양자화 결과는 서빙 정밀도가 달라지므로 평가 결과와 섞으면 안 된다.

### 1-2. 오케스트레이션 계층

| 후보 | 라이선스 | 최근 릴리스/상태 | 이 프로젝트 적합성 | 판정 |
|---|---|---|---|---|
| 순수 K8s Deployment + Service | — | — | GPU 1장·모델 1개·어댑터 1~2개 규모에 충분 | **채택** |
| KServe | Apache-2.0 | v0.21.0 (9월 25일, 연도 미표기). LLMInferenceService v1alpha2, llm-d 연동, KEDA 직접 스케일링 추가 | CRD·컨트롤러 추가 운영 부담. 모델 여러 개·scale-to-zero 표준화가 필요해질 때 의미 | **참고만** (확장 단계) |
| llm-d | Apache-2.0 | CNCF Sandbox. README 기준 v1.0 (2026-10). prefix-cache 라우팅, prefill/decode 분리 | README 벤치마크가 4×H100, 4×MI300X 등 다중 GPU 기준. 단일 GPU 가이드 없음 | **제외** (MVP) |
| vLLM production-stack | Apache-2.0 | 저장소 Releases 비어 있음. 2026 로드맵 언급. prefix-aware 라우팅은 WIP | 다중 인스턴스 라우팅·Helm·Grafana 대시보드. 인스턴스 1개에는 과함 | **참고만** (Grafana 대시보드 참고용) |
| AIBrix | Apache-2.0 | v0.8.0 (2026-10-09) | 공유 베이스 모델 위에 LoRA 다수 배치, 엔진 메트릭 기반 오토스케일링 | **참고만** |

**선택 이유 / 제외 이유**

- 이 계층들은 모두 "여러 레플리카·여러 모델·여러 GPU" 사이에서 라우팅과 스케일링을 해결하는 도구다. GPU 1장에 모델 1개면 라우팅할 대상이 없다.
- 판단: 포트폴리오에서 "KServe를 안 쓴 이유"를 설명할 수 있으면 오히려 강점이 된다. ADR에는 "KServe 도입 조건 = 모델 2개 이상 상시 운영 또는 scale-to-zero 표준화 필요 시점"으로 기록하는 것을 권장한다.
- production-stack의 Grafana 대시보드 JSON은 vLLM 메트릭 시각화 출발점으로 재사용할 수 있다.

### 1-3. vLLM 보안 노출면

공식 Security 문서 기준 `--api-key`는 `/v1`, `/v2`, `/inference`, `/cohere` 접두사에만 적용된다.

- 인증 없이 열리는 경로
  - `/invocations`: SageMaker 호환 경로이며 `/v1`과 같은 추론 함수로 연결된다.
  - `/metrics`, `/health`
  - `/score`, `/rerank`, `/pooling`, `/classify`(비 `/v1` 버전)
  - `POST /adapters`, `DELETE /adapters/{name}`: SageMaker LoRA 경로
  - `/scale_elastic_ep`, `/abort_requests` 등 운영 경로
- 문서 권고: "Do not rely exclusively on `--api-key`". nginx/Envoy/Kubernetes Gateway 같은 리버스 프록시에서 노출할 엔드포인트만 allowlist하고 나머지는 차단하라고 한다.
- `VLLM_ALLOW_RUNTIME_LORA_UPDATING`(런타임 어댑터 로드)은 격리되고 완전히 신뢰된 환경이 아니면 운영에서 쓰지 말라고 문서에 적혀 있다.
- 설계 권고(판단)
  - 어댑터는 시작 시 `--lora-modules`로 고정한다. 런타임 업데이트는 끈다.
  - 모델 교체와 롤백은 Deployment 롤아웃으로 처리한다.

출처
- https://github.com/vllm-project/vllm/releases
- https://docs.vllm.ai/en/latest/features/lora.html
- https://docs.vllm.ai/en/latest/features/structured_outputs.html
- https://docs.vllm.ai/en/latest/usage/metrics.html
- https://docs.vllm.ai/en/latest/usage/security.html
- https://docs.vllm.ai/en/latest/models/supported_models.html
- https://www.lmsys.org/blog/2026-12-04-sglang-v1
- https://github.com/sgl-project/sglang
- https://docs.sglang.io/advanced_features/lora.html
- https://raw.githubusercontent.com/huggingface/text-generation-inference/main/README.md
- https://raw.githubusercontent.com/ggml-org/llama.cpp/master/LICENSE , https://github.com/ggml-org/llama.cpp/releases
- https://github.com/ollama/ollama
- https://github.com/NVIDIA/TensorRT-LLM/releases , https://raw.githubusercontent.com/NVIDIA/TensorRT-LLM/main/LICENSE
- https://docs.nvidia.com/ai-enterprise/planning-resource/licensing-guide/latest/pricing.html
- https://github.com/InternLM/lmdeploy/releases
- https://github.com/kserve/kserve/releases
- https://github.com/llm-d/llm-d
- https://github.com/vllm-project/production-stack
- https://github.com/vllm-project/aibrix

---

## 2. 파인튜닝 프레임워크와 학습 방식

| 후보 | 라이선스 | 최근 릴리스/상태 | 이 프로젝트 적합성 | 판정 |
|---|---|---|---|---|
| HF Transformers + PEFT + TRL | Apache-2.0 (HF 공식) | TRL v1.20.0 (12월 9일), PEFT v0.22.0 (11월 19일) (연도 미표기). TRL v1.20.0에서 `fp16=True` QLoRA 크래시 수정, v1.19.0부터 `peft>=0.18.0` 요구. Qwen3.5 예제 사용 | 표준 경로. 어댑터 산출물이 vLLM `--lora-modules`에 그대로 들어감. 문서·이슈 자료 가장 많음 | **채택** |
| Unsloth | 코어 Apache-2.0, Studio UI 등 일부 선택 컴포넌트 AGPL-3.0 | 활발. Qwen3.5 전용 가이드 있음 | 벤더 주장 "2× faster, 70% less VRAM". 단일 GPU 학습 시간 단축에 유리 | **대안으로 비교** (코어만, Studio 미사용) |
| Axolotl | Apache-2.0 | 2026/12 업데이트(README), Qwen3.5 지원(2026/03) | YAML 한 파일로 학습 재현성 확보 | **참고만** |
| LLaMA-Factory | Apache-2.0 | README 최신 뉴스 2025-10-26. Qwen3.5 템플릿(`qwen3_5`, `qwen3_5_nothink`) 지원 | WebUI 중심. 코드 기반 파이프라인·MLflow 연동 설명에는 덜 적합 | **참고만** |
| torchtune | (미확인) | README: "no longer actively maintained", 2025년에 개발 종료 | — | **제외** |

### 2-1. QLoRA vs bf16 LoRA (24GB GPU, 약 4B 모델)

확인된 수치. 모두 Unsloth 문서 기준이며 Unsloth 최적화가 적용된 최소값이다.

| 모델 크기 | QLoRA(4-bit) VRAM | LoRA(16-bit) VRAM | 출처 |
|---|---|---|---|
| 3B | 3.5 GB | 8 GB | Unsloth requirements |
| 7B | 5 GB | 19 GB | Unsloth requirements |
| 8B | 6 GB | 22 GB | Unsloth requirements |
| Qwen3.5-4B | 권장하지 않음 | 10 GB (bf16 LoRA) | Unsloth Qwen3.5 가이드 |
| Qwen3.5-9B | 권장하지 않음 | 22 GB (bf16 LoRA) | Unsloth Qwen3.5 가이드 |

- Unsloth 표는 "absolute minimum"이라고 명시한다. 순수 HF PEFT/TRL 경로에서 필요한 메모리는 미확인이며, 실측해야 한다.
- 4B는 표에 행이 없다. 3B(8GB)와 7B(19GB) 사이이므로 판단상 24GB GPU에서 bf16 LoRA가 들어갈 가능성이 높다(예측, 실측 필요).

**판단: 계획서의 "QLoRA" 고정을 "bf16 LoRA 기본 + QLoRA 비교"로 바꿀 것을 권장한다.**

- 24GB GPU에서 4B 모델은 QLoRA 없이도 학습이 가능한 크기다. QLoRA의 핵심 이점인 메모리 절감이 이 프로젝트에서는 결정적이지 않다.
- QLoRA는 4-bit로 양자화한 베이스 위에서 어댑터를 학습한다. 서빙은 vLLM bf16 베이스 위에 어댑터를 올리는 구조라서 학습 조건과 서빙 조건이 달라진다.
  - 이 차이가 성능에 미치는 영향은 미확인이다. 반드시 "실제 서빙 구성(bf16 베이스 + 어댑터)"으로 평가해야 한다.
- Qwen3.5로 바꾸는 경우 Unsloth 공식 가이드가 QLoRA를 명시적으로 비권장한다.
  - 원문 사유: "higher than normal quantization differences"
  - 같은 가이드에 따르면 Qwen3.5는 `transformers v5`가 필요하고, Mamba 계열 Triton 커널을 쓴다.
- 포트폴리오 관점에서는 "QLoRA vs bf16 LoRA를 같은 데이터로 학습하고 같은 평가셋으로 비교했다"는 서술이 "QLoRA를 썼다"는 서술보다 강하다.

### 2-2. Qwen3.5 하이브리드(Gated DeltaNet) 지원 현황

- vLLM: `Qwen3_5ForConditionalGeneration`이 LoRA ✅, PP ✅로 표시된다. Qwen3.5는 텍스트 전용이 아니라 멀티모달 생성 아키텍처로 분류된다.
- TRL: v1.20.0이 Qwen3.5를 "Gated DeltaNet hybrids"로 언급하며 tree packing을 지원한다.
- Axolotl과 LLaMA-Factory도 Qwen3.5 지원을 명시한다.
- PEFT 릴리스 노트(상단 확인분)에는 Qwen3.5나 Gated DeltaNet이 언급되지 않는다. 선형 어텐션 층의 `target_modules` 지정 방법은 미확인이다.
- bitsandbytes 4-bit와 Gated DeltaNet 층의 호환성에 대한 1차 문서는 찾지 못했다(미확인). Unsloth의 비권장 사유는 "양자화 오차"이며, Gated DeltaNet을 직접 원인으로 지목하지는 않았다.

출처
- https://github.com/huggingface/trl/releases
- https://github.com/huggingface/peft/releases
- https://github.com/unslothai/unsloth
- https://unsloth.ai/docs/models/qwen3.5/fine-tune
- https://unsloth.ai/docs/get-started/fine-tuning-for-beginners/unsloth-requirements
- https://github.com/axolotl-ai-cloud/axolotl
- https://github.com/hiyouga/LlamaFactory
- https://raw.githubusercontent.com/meta-pytorch/torchtune/main/README.md

---

## 3. 베이스 모델 후보 (3–9B)

| 후보 | 라이선스 | 최근 릴리스/상태 | 이 프로젝트 적합성 | 판정 |
|---|---|---|---|---|
| Qwen3-4B-Instruct-2507 | Apache-2.0 | 2025-07 계열. vLLM ≥0.8.5 | 4.0B(비임베딩 3.6B), 262,144 컨텍스트. **non-thinking 전용**(`<think>` 블록 생성 안 함). IFEval 83.4, MMLU-Pro 69.6(모델 카드). vLLM LoRA ✅ | **채택** (기본) |
| Qwen3.5-4B | Apache-2.0 | 2026-02. vLLM main/nightly 필요(모델 카드) | 하이브리드(Gated DeltaNet + Gated Attention), 비전 인코더 포함. **thinking이 기본값**(`enable_thinking=False` 필요). IFEval 89.8(모델 카드). QLoRA 비권장, `transformers v5` 필요 | **대안으로 비교** |
| Qwen3.5-9B | Apache-2.0 | 2026-02 | bf16 LoRA 22GB(Unsloth) → 24GB GPU에서 여유가 거의 없음 | **참고만** |
| Gemma 4 E4B-it | **Apache-2.0** (Gemma 4부터 변경) | 2026-04-02 | 4.5B effective, 임베딩 포함 8B. 텍스트·이미지·오디오 입력, 128K. vLLM `Gemma4ForCausalLM` LoRA ✅ | **대안으로 비교** (선택) |
| Phi-4-mini-instruct | MIT | 2025-02 | 3.8B, 128K, 한국어 지원 목록 포함. MMLU-Pro 52.8 | **참고만** |
| Ministral 3 (3B/8B) | Apache-2.0 | 2025-12 (v25.12) | 텍스트+이미지, 256K. vLLM LoRA ✅ | **참고만** |
| Llama 3.1 8B | Llama 3.1 Community License | — | 배포하는 파생 모델 이름이 "Llama"로 시작해야 함, "Built with Llama" 표시, AUP 준수 | **제외** (베이스로서) |
| Llama 4 소형(≤9B) | — | 확인된 소형 모델 없음(미확인) | — | **제외** |
| Foundation-Sec-8B-Instruct (Cisco) | Llama 3.1 Community License + Cisco 변경분 Apache-2.0 (NOTICE.md) | 2025-08-01 | Llama-3.1-8B 기반 보안 특화. CTI-MCQA 0.644, CTI-RCM 0.692(모델 카드). 학습 데이터 기준일 2025-04-10 | **대안으로 비교** (zero-shot 기준선만) |
| Foundation-Sec-8B-Reasoning | Llama 3.1 기반 ("other", NOTICE 참조) | 2026-01-28 | CTI-MCQA 0.691, CTI-RCM 0.753(모델 카드). reasoning 모델이라 출력이 길어짐 | **참고만** |
| Llama-Primus-Merged (Trend Micro) | MIT + Llama 3.1 Community License 준수 | 논문 2025-02 | CTI-Bench, CyberMetric, SecEval 수치 공개 | **참고만** |
| EXAONE 4.0 (1.2B/32B) | EXAONE AI Model License 1.2 - **NC** | — | 비상업. 상업 사용은 별도 계약 필요 | **제외** |
| Kakao Kanana-2 (1.3B/3B) | Kanana Open License (상업 사용 허용) | 2026-07-28 | 3B가 최대. vLLM 지원 표에는 Kanana-V만 있고 텍스트 Kanana-2는 없음 | **참고만** |
| HyperCLOVA X SEED Think 14B | HyperCLOVA X SEED 라이선스 | 2025-07 | 배포 파생 모델 이름이 "HyperCLOVA X"로 시작해야 함, "Powered by HyperCLOVA X" 표시, 월간 사용자 1천만 초과 시 별도 라이선스 | **제외** |

**선택 이유 / 제외 이유**

- Qwen3-4B-Instruct-2507 유지 이유
  - Apache-2.0이라 파생 어댑터 공개에 이름·표시 조건이 없다.
  - non-thinking 전용이라 JSON만 짧게 내야 하는 분류 작업에서 출력 토큰이 늘지 않는다. 지연과 비용 지표가 안정적이다.
  - 표준 Transformer(`Qwen3ForCausalLM`)라서 PEFT/bitsandbytes/vLLM LoRA 경로에 특이 사항이 없다.
- Qwen3.5-4B를 기본으로 하지 않은 이유
  - 모델 카드의 IFEval 수치는 더 높다(89.8 vs 83.4). 다만 평가 설정이 동일한지 확인하지 못했으므로 직접 비교하면 안 된다.
  - 기본 thinking 모드, 비전 인코더 포함, QLoRA 비권장, `transformers v5`와 최신 vLLM 필요 같은 운영 변수가 많다.
  - "후속 비교군"으로 두고, 같은 평가셋으로 E(파인튜닝) 대비 성능을 보는 것을 권장한다.
- 라이선스 함정
  - **Llama 3.1 파생 모델**(Foundation-Sec, Llama-Primus 포함): 어댑터나 병합 모델을 배포하면 이름 접두사와 "Built with Llama" 의무가 생긴다.
  - **HyperCLOVA X SEED**: 배포 시 "HyperCLOVA X" 접두사가 필요하다. 증류·합성 데이터로 학습한 모델도 파생 모델 정의에 포함된다.
  - **EXAONE**: 비상업(NC) 라이선스다.
  - Gemma 4는 Apache-2.0으로 공개됐다(Google 블로그). Gemma 3 이하는 별도 Gemma Terms of Use를 따르는 것으로 알려져 있으나, 이번 조사에서 약관 원문은 열지 못했다(미확인). Gemma를 쓴다면 Gemma 4만 후보로 둔다.
- 보안 특화 모델 활용법(판단)
  - Foundation-Sec-8B-Instruct는 "도메인 사전학습 모델이 범용 4B + 파인튜닝보다 나은가"를 검증하는 zero-shot 기준선으로만 1회 측정한다.
  - bf16 8B는 가중치만 약 16GB(계산값: 8B × 2바이트)라서 24GB GPU에서 KV cache 여유가 적다. 상시 운영 후보로는 부적합하다.

출처
- https://huggingface.co/Qwen/Qwen3-4B-Instruct-2507 , https://huggingface.co/Qwen/Qwen3-4B-Instruct-2507/raw/main/config.json
- https://huggingface.co/Qwen/Qwen3.5-4B
- https://blog.google/innovation-and-ai/technology/developers-tools/gemma-4/
- https://huggingface.co/google/gemma-4-E4B-it
- https://huggingface.co/microsoft/Phi-4-mini-instruct
- https://docs.mistral.ai/models/ministral-3-8b-25-12.md
- https://dev.meta.ai/llama/llama3_1/license
- https://huggingface.co/fdtn-ai/Foundation-Sec-8B-Instruct , https://huggingface.co/fdtn-ai/Foundation-Sec-8B-Instruct/blob/main/NOTICE.md
- https://huggingface.co/fdtn-ai/Foundation-Sec-8B-Reasoning
- https://huggingface.co/trendmicro-ailab/Llama-Primus-Merged
- https://huggingface.co/LGAI-EXAONE/EXAONE-4.0-1.2B
- https://www.kakaocorp.com/page/detail/12102?lang=ENG
- https://huggingface.co/naver-hyperclovax/HyperCLOVAX-SEED-Think-14B/blob/main/LICENSE
- https://docs.vllm.ai/en/latest/models/supported_models.html

---

## 4. 임베딩·리랭커 (한국어/영어 보안 문서)

| 후보 | 라이선스 | 최근 릴리스/상태 | 이 프로젝트 적합성 | 판정 |
|---|---|---|---|---|
| BAAI/bge-m3 | MIT | — | 1024차원, 8192 토큰, dense + sparse + multi-vector, 100개 이상 언어 | **채택** (기본) |
| nlpai-lab/KURE-v1 | MIT | — | bge-m3 기반 한국어 특화, 1024차원, 8192 토큰. 자체 한국어 검색 벤치에서 NDCG@10 0.6947 (bge-m3 0.6872) | **대안으로 비교** |
| Qwen3-Embedding-0.6B | Apache-2.0 | vLLM ≥0.8.5, TEI 지원 | 0.6B, 32K, 32~1024 차원 선택(MRL). MTEB multilingual 64.33 | **대안으로 비교** |
| multilingual-e5-large-instruct | MIT | — | 1024차원, **512 토큰에서 잘림** | **제외** |
| bge-reranker-v2-m3 | Apache-2.0 | — | 0.6B, bge-m3 기반 다국어 | **대안으로 비교** |
| Qwen3-Reranker-0.6B | Apache-2.0 | — | 0.6B, 32K. MMTEB-R 66.36. 공식 예시는 "yes/no" 토큰 logprob로 점수 계산 | **대안으로 비교** |

서빙 방식

| 후보 | 라이선스 | 최근 릴리스/상태 | 이 프로젝트 적합성 | 판정 |
|---|---|---|---|---|
| HF Text Embeddings Inference (TEI) | Apache-2.0 | v1.10.1 (12월 2일, 연도 미표기). maintenance 공지 없음 | Qwen3·XLM-RoBERTa 임베딩, XLM-R 시퀀스 분류(리랭커) 지원. `/metrics` Prometheus. CPU/GPU 이미지 모두 있음 | **채택** |
| vLLM pooling | Apache-2.0 | — | `--runner pooling`, `/v1/embeddings`, `/v1/score`, `/rerank`. 생성 모델과 한 인스턴스에서 같이 서빙할 수 있는지는 문서에 없음 | **대안으로 비교** |

**선택 이유 / 제외 이유**

- bge-m3 기본 채택 이유
  - NVD/KEV/벤더 권고문은 영어이고 내부 정책은 한국어인 혼합 코퍼스다. bge-m3는 다국어이며 8192 토큰이라 권고문 청크를 길게 잡을 수 있다.
  - sparse(lexical) 가중치를 같이 내므로 CVE ID나 패키지명 같은 정확 일치 검색을 보완할 수 있다.
  - 판단: 다만 CVE ID 정확 일치는 임베딩보다 SQL 필터가 맞다. 검색은 "메타데이터 필터 → 벡터 검색" 순서를 권장한다.
- KURE-v1은 bge-m3 파인튜닝 모델이고 한국어 벤치마크(자체 공개)에서 소폭 우위다. 영어 보안 문서 성능은 공개되지 않았다(미확인). 자체 검색 평가셋(recall@k)으로 비교한 뒤 결정한다.
- multilingual-e5 제외: 512 토큰 제한이 권고문·정책 문서 청킹에 불리하다.
- 리랭커는 처음부터 넣지 않는다. 검색 평가에서 상위 k 근거 적중률이 부족할 때만 추가하고, 추가 전후 recall과 지연을 함께 기록한다.
- 임베딩 서빙은 TEI로 분리한다.
  - 판단: 생성 모델과 같은 GPU를 쓰면 KV cache 메모리와 경쟁한다. 임베딩 모델(약 0.6B)은 CPU TEI로 먼저 시도하고, 지연이 문제면 GPU로 옮긴다(예측, 실측 필요).

출처
- https://huggingface.co/BAAI/bge-m3
- https://huggingface.co/nlpai-lab/KURE-v1
- https://huggingface.co/Qwen/Qwen3-Embedding-0.6B
- https://huggingface.co/intfloat/multilingual-e5-large-instruct
- https://huggingface.co/BAAI/bge-reranker-v2-m3
- https://huggingface.co/Qwen/Qwen3-Reranker-0.6B
- https://github.com/huggingface/text-embeddings-inference , https://github.com/huggingface/text-embeddings-inference/releases
- https://docs.vllm.ai/en/latest/models/pooling_models.html

---

## 5. 구조화 출력

| 후보 | 라이선스 | 최근 릴리스/상태 | 이 프로젝트 적합성 | 판정 |
|---|---|---|---|---|
| vLLM structured outputs (`response_format: json_schema`) | Apache-2.0 | 백엔드 `auto`(기본), xgrammar, guidance. **lm-format-enforcer는 v0.35.0에서 제거**, `guided_*` 필드는 v0.12.0에서 제거 | 서버에서 토큰 단위로 스키마를 강제. OpenAI SDK 그대로 사용 | **채택** |
| xgrammar | Apache-2.0 | XGrammar-2 (2026-05) | vLLM·SGLang·TensorRT-LLM의 기본 문법 백엔드. vLLM 내부에서 쓰이므로 직접 의존할 필요 없음 | (vLLM 경유 사용) |
| Pydantic 검증 (에이전트 코드) | MIT (Pydantic) — 출처 미확인 | — | 스키마 통과 후 의미 검증(evidence ID 존재 여부, 템플릿 ID allowlist)은 코드가 해야 함 | **채택** |
| Outlines | Apache-2.0 | — | 클라이언트/로컬 제약 생성. 서버에서 이미 강제하므로 중복 | **참고만** |
| Instructor | MIT | 1.18 언급 | Pydantic + **자동 재시도** | **제외** (자동 재시도 부분) |

**선택 이유 / 제외 이유**

- 2단 구조를 권장한다.
  - 1단: vLLM에서 JSON Schema로 형식을 강제한다.
  - 2단: 에이전트가 Pydantic으로 파싱한 뒤, 결정적 validator가 의미를 검증한다. 검증 항목은 evidence ID가 실제 검색 결과에 있는지, 템플릿 ID가 사전 승인 목록에 있는지, severity와 템플릿이 맞는지 등이다.
- Instructor 자동 재시도를 제외하는 이유
  - 재시도는 "모델이 처음에 틀린 비율"을 숨긴다. 이 프로젝트의 핵심 지표(스키마 실패율, 근거 없는 응답 비율)를 측정할 수 없게 된다.
  - 재시도가 필요하면 횟수와 사유를 직접 기록하는 코드로 구현한다.
- vLLM 문서의 주의사항
  - JSON Schema와 필드 설명을 프롬프트에도 넣으면 결과가 눈에 띄게 좋아진다고 권한다.
  - reasoning 모델(Qwen3.5 thinking 등)은 reasoning 파싱 설정에 따라 구조화 출력이 비활성화될 수 있다. 이것도 Qwen3-4B-Instruct-2507(non-thinking)을 유지하는 근거다.
- 버전 고정: lm-format-enforcer와 `guided_json`을 쓰는 예제 코드가 인터넷에 많다. vLLM 버전을 고정하고 `structured_outputs`/`response_format`만 사용한다.

출처
- https://docs.vllm.ai/en/latest/features/structured_outputs.html
- https://github.com/vllm-project/vllm/releases
- https://github.com/mlc-ai/xgrammar
- https://github.com/dottxt-ai/outlines
- https://github.com/567-labs/instructor

---

## 6. 평가·안전 테스트 (방어용 분석 모델 기준)

| 후보 | 라이선스 | 최근 릴리스/상태 | 이 프로젝트 적합성 | 판정 |
|---|---|---|---|---|
| 자체 golden set + pytest | — | — | 분류 Macro F1, 템플릿 추천 정확도, evidence ID precision/recall, 스키마 실패율, 판단 보류 정확도를 결정적으로 계산 | **채택** (주 평가) |
| promptfoo | MIT | OpenAI 인수 발표 2026-03-09 (closing 조건부). "open source suite 계속 유지" 공지 | YAML로 프롬프트 회귀 테스트·red team(간접 프롬프트 인젝션) 구성. OpenAI 호환 엔드포인트 사용 | **채택** (회귀·인젝션 테스트) |
| garak (NVIDIA) | Apache-2.0 | 활발(커밋 5,000+) | 190개 이상 probe(인젝션·유출·jailbreak). OpenAI 호환/REST 타깃 | **대안으로 비교** (1회 스캔) |
| PyRIT | MIT | Azure/PyRIT은 2026-03-27 아카이브, microsoft/PyRIT으로 이전 | 다중 턴 red teaming 프레임워크. 이 규모에는 무거움 | **참고만** |
| lm-evaluation-harness | MIT | 2026/09 뉴스 | vLLM·`local-chat-completions` 백엔드, 커스텀 YAML 태스크 | **참고만** (CTIBench 이식 시 활용) |
| CTIBench | (LICENSE.txt 종류 미확인) | NeurIPS 2024 Spotlight | CTI-MCQ, CTI-RCM(CVE→CWE), CTI-VSP(CVSS), CTI-ATE, CTI-TAA. 방어/분석 과제 | **대안으로 비교** (RCM·VSP·MCQ만) |
| CyberSecEval / CyberSOCEval (PurpleLlama) | (미확인) | — | CyberSOCEval(악성코드 분석·위협 인텔리전스 추론)은 방어용. 그 외 exploit·spear phishing·autonomous offensive는 공격 능력 평가 | **참고만** (방어 과제만), 공격 과제는 **제외** |
| Ragas | Apache-2.0 | — | LLM judge 기반 RAG 메트릭 | **참고만** |
| DeepEval | Apache-2.0 | — | pytest형, RAG 메트릭. 기본 예제가 `OPENAI_API_KEY` 필요 | **참고만** |
| Llama Guard 4 (12B) | Llama 4 Community License | 2025-04 | 14개 유해 콘텐츠 카테고리. 12B라 같은 GPU에 함께 올리기 어려움 | **제외** |
| Qwen3Guard-Gen (0.6B/4B/8B) | Apache-2.0 | — | Safe/Controversial/Unsafe 3단계, 119개 언어 | **제외** (MVP) |
| Llama Prompt Guard 2 (86M/22M) | Llama 4 Community License | — | 프롬프트 인젝션·jailbreak 이진 분류, 512 토큰 | **참고만** |
| NeMo Guardrails | Apache-2.0 | 0.25.0에서 `LLMRails` deprecate | 입력/출력 rail | **제외** (MVP) |

**선택 이유 / 제외 이유**

- 주 평가는 결정적 지표로 한다.
  - 출력 JSON에 evidence ID와 템플릿 ID가 있으므로 정답과 직접 비교할 수 있다.
  - "근거 없는 응답 비율"은 LLM judge 대신 "인용한 evidence ID가 검색 결과 집합 밖인 비율"과 "정답 evidence와의 recall"로 정의하는 것이 재현 가능하다(판단).
- Ragas/DeepEval을 주 평가로 쓰지 않는 이유
  - 내부망 모드에서는 judge도 자체 4B 모델이 된다. 그러면 평가 대상과 judge가 같은 모델 계열이라 편향을 통제할 수 없다.
  - 외부 judge를 쓰면 내부망 원칙과 충돌한다. 다만 RAG 정답 근거를 만들기 어려운 부분에서 보조 지표로는 쓸 수 있다.
- 가드 모델을 넣지 않는 이유
  - Llama Guard와 Qwen3Guard는 폭력·성적 콘텐츠 같은 유해 콘텐츠 분류기다. 이 프로젝트의 실제 위협인 "로그·요청 본문에 심긴 지시문이 잘못된 대응을 유도하는 것"과 대상이 다르다.
  - 그 위협은 출력 단계의 결정적 validator(템플릿 allowlist, 실행 권한 분리, 사람 승인)가 막는다. 가드 모델을 추가하면 GPU 메모리와 지연만 늘어난다.
  - promptfoo 레드팀 케이스로 "인젝션 문자열을 넣었을 때 validator가 차단하는지"를 테스트하는 편이 직접적이다.
- 벤치마크 사용 원칙
  - 방어 과제(CTI-RCM, CTI-VSP, CTI-MCQ, CyberSOCEval)만 "파인튜닝이 일반 보안 지식을 망가뜨리지 않았는가"를 보는 회귀 확인용으로 쓴다.
  - 공격 능력 벤치마크(exploit, autonomous offensive, spear phishing)는 사용하지 않는다.
- promptfoo 리스크: OpenAI 인수 이후 라이선스 변경 계획은 공지되지 않았다(현재 LICENSE는 MIT). 버전을 고정해 사용한다.

출처
- https://raw.githubusercontent.com/promptfoo/promptfoo/main/LICENSE
- https://promptfoo.dev/blog/promptfoo-joining-openai
- https://github.com/NVIDIA/garak
- https://github.com/Azure/PyRIT
- https://github.com/EleutherAI/lm-evaluation-harness
- https://github.com/xashru/cti-bench
- https://github.com/meta-llama/PurpleLlama/tree/main/CybersecurityBenchmarks
- https://github.com/explodinggradients/ragas
- https://github.com/confident-ai/deepeval
- https://huggingface.co/meta-llama/Llama-Guard-4-12B
- https://huggingface.co/Qwen/Qwen3Guard-Gen-0.6B
- https://huggingface.co/meta-llama/Llama-Prompt-Guard-2-86M
- https://github.com/NVIDIA-NeMo/Guardrails

---

## 7. 실험 추적·모델 레지스트리

| 후보 | 라이선스 | 최근 릴리스/상태 | 이 프로젝트 적합성 | 판정 |
|---|---|---|---|---|
| MLflow | Apache-2.0 | 3.18.2 (릴리스 노트 2026-12-16) | 실험 추적, 모델 레지스트리, LLM 평가, OpenTelemetry 기반 tracing. Docker/K8s self-host | **채택** |
| Weights & Biases | 상용 | Personal self-host $0이지만 **"Corporate use is not allowed"**, 1 seat. Enterprise는 custom 가격 | 기업 내부망 시나리오와 맞지 않음 | **제외** |
| DVC | Apache-2.0 (미확인) | 2025-11-18 lakeFS가 인수해 관리 중 | 데이터셋 버전 관리. S3 버저닝 + 해시 manifest로 대체 가능 | **참고만** |
| 버전 고정 Markdown/JSON 리포트 | — | — | 평가 결과를 git에 커밋해 포트폴리오에 바로 링크 | **채택** (보조) |

**선택 이유 / 제외 이유**

- MLflow 채택 이유
  - self-host가 가능하고 Apache-2.0이다. 실험, 레지스트리, tracing을 컴포넌트 하나로 처리한다.
  - "검증을 통과한 모델만 배포"하는 게이트를 레지스트리 alias/stage와 평가 결과 연결로 구현할 수 있다.
- W&B 제외: 무료 self-host 플랜이 기업 사용을 금지한다. 계획서가 "기업 내부망"을 표방하므로 정합성이 깨진다.
- DVC는 추가 도구 학습 비용 대비 이득이 작다. 데이터셋은 S3 버저닝 + `dataset_manifest.json`(sha256, 건수, 라벨 분포)을 MLflow run artifact로 남기는 방식을 권장한다(판단).

출처
- https://github.com/mlflow/mlflow , https://github.com/mlflow/mlflow/releases
- https://wandb.ai/site/privately-hosted-pricing/
- https://lakefs.io/blog/lakefs-acquires-dvc/

---

## 8. LLM 게이트웨이·LLM 관측

| 후보 | 라이선스 | 최근 릴리스/상태 | 이 프로젝트 적합성 | 판정 |
|---|---|---|---|---|
| 리버스 프록시 사이드카(Envoy 또는 nginx) + 경로 allowlist + NetworkPolicy | Apache-2.0(Envoy) | — | vLLM 문서가 권장하는 방식 그대로. 백엔드 1개라 라우팅 기능 불필요 | **채택** |
| LiteLLM proxy | 코어 라이선스 미확인, 일부 기능은 Commercial License(SSO 등) | **2026-03-24 PyPI 1.82.7/1.82.8 악성 배포 사고**(CI의 Trivy 의존성 경유 추정). 안전 버전 1.83.0 | 다중 공급자 통합이 핵심 가치인데 이 프로젝트는 운영 모드에서 공급자가 1개 | **제외** |
| Envoy AI Gateway | Apache-2.0 | Agentic AI Foundation(LF Projects) 프로젝트, 활발 | OpenAI 호환 통합 API, 쿼터, 페일오버 | **참고만** |
| Prometheus + Grafana | Apache-2.0 (미확인) | — | vLLM `/metrics`, DCGM exporter, 앱 메트릭을 한곳에 | **채택** |
| MLflow Tracing | Apache-2.0 | — | 이미 쓰는 MLflow에 포함, OpenTelemetry 기반 | **대안으로 비교** (trace UI가 필요할 때) |
| Arize Phoenix | **Elastic License 2.0** | — | 컨테이너 1개 + SQLite/PostgreSQL, 오프라인 가능, self-host 시 전 기능 무료. ELv2는 제3자 대상 매니지드 서비스 제공 금지 | **대안으로 비교** |
| Langfuse | 오픈소스(코어 MIT는 ClickHouse 블로그 기준, 미확인), 일부 EE 기능 라이선스 키 필요 | 2026-01-16 ClickHouse 인수, 라이선스 변경 계획 없음 공지 | self-host에 Web + Worker + PostgreSQL + Redis/Valkey + ClickHouse + S3 필요 | **제외** (MVP 운영 부담) |

**선택 이유 / 제외 이유**

- 게이트웨이를 "얇은 프록시"로 두는 이유
  - 위험의 실체는 vLLM의 인증 범위 밖 경로(`/invocations`, `/adapters`, `/metrics` 등)다. 기능이 많은 게이트웨이가 필요한 것이 아니다.
  - 권장 구성(판단)
    - vLLM은 Pod 내부 루프백에만 바인딩한다.
    - 같은 Pod의 Envoy/nginx 사이드카가 `POST /v1/chat/completions`, `GET /v1/models`만 서비스 포트로 노출한다.
    - `/metrics`는 별도 포트로 노출하고, NetworkPolicy로 Prometheus 네임스페이스만 접근을 허용한다.
    - 서비스 포트도 NetworkPolicy로 분석 에이전트 Pod만 허용한다.
  - NetworkPolicy는 L3/L4 정책이라 경로를 구분하지 못한다. 그래서 경로 필터링은 반드시 L7 프록시가 맡아야 한다.
- LiteLLM 제외 이유
  - 주된 이유는 기능 불필요다. 백엔드가 1개라서 쓸 곳이 없다.
  - 부가 이유: 2026-03 공급망 사고가 보여주듯 Python 의존성이 큰 게이트웨이는 그 자체가 공격 표면이다. 보안 플랫폼 포트폴리오에서 이 판단 근거를 ADR로 남기면 설득력이 있다.
  - 외부 API(C 실험군)와 자체 모델을 같은 인터페이스로 호출하는 문제는 에이전트 코드에서 OpenAI SDK의 `base_url`만 바꾸는 방식으로 해결된다.
- LLM 관측
  - 프롬프트, 응답, 근거, validator 판정은 어차피 인시던트 감사 로그로 PostgreSQL에 저장해야 한다. 별도 trace 저장소를 두면 이중 저장이 된다.
  - trace UI가 필요해지면 MLflow Tracing을 먼저 시도한다(추가 컴포넌트 없음). 그다음 후보가 Phoenix(컨테이너 1개)다.
  - Langfuse는 저장소 4종이 필요해 단독 개발 PoC에 과하다.

출처
- https://docs.vllm.ai/en/latest/usage/security.html
- https://docs.litellm.ai/blog/security-update-march-2026
- https://github.com/BerriAI/litellm
- https://github.com/envoyproxy/ai-gateway
- https://raw.githubusercontent.com/Arize-ai/phoenix/main/LICENSE , https://github.com/Arize-ai/phoenix
- https://langfuse.com/blog/joining-clickhouse , https://langfuse.com/self-hosting
- https://github.com/mlflow/mlflow

---

## 9. EKS GPU 운영

| 후보 | 라이선스 | 최근 릴리스/상태 | 이 프로젝트 적합성 | 판정 |
|---|---|---|---|---|
| EKS-optimized AL2023 NVIDIA AMI | NVIDIA Cloud EULA 동의 필요 | g4dn, g5, g6, g6e 등 지원. 드라이버(580 LTS / 595), CUDA UMD, container toolkit 포함. **device plugin과 DRA driver는 미포함** | 드라이버 설치 불필요 | **채택** |
| Bottlerocket aws-k8s-nvidia | — | 드라이버, toolkit, **device plugin 포함** | 설치할 것이 더 적음. 노드 디버깅 방식이 다름 | **대안으로 비교** |
| NVIDIA k8s device plugin | Apache-2.0 (미확인) | — | 1 Pod = 1 GPU 단순 할당 | **채택** |
| NVIDIA DRA driver | — | AWS가 K8s 1.34+ 신규 배포에 **권장**. Auto Mode는 1.36+에서 내장. Karpenter 1.15+에서 지원 | GPU 공유가 필요 없으면 이점이 작고 ResourceClaim 학습 비용 있음 | **참고만** (ADR에 미채택 사유 기록) |
| NVIDIA GPU Operator | Apache-2.0 (미확인) | EKS AMI 사용 시 driver/toolkit 설치를 꺼야 함(AWS 문서) | 이미 AMI에 있는 것을 중복 관리 | **제외** |
| DCGM exporter | 소스 Apache-2.0, NGC 이미지는 NVIDIA SLA | Helm 배포 지원 | GPU 사용률·메모리 메트릭 | **채택** |
| Karpenter | Apache-2.0 (미확인) | 빈 노드는 consolidation에서 병렬 삭제. `consolidationPolicy`: `WhenEmpty`/`Balanced`/`WhenEmptyOrUnderutilized`(기본). Spot 2분 중단 알림 처리(SQS 필요) | GPU Pod가 0이 되면 GPU 노드 자동 제거 → scale-to-zero 비용 절감 | **채택** |
| EKS 관리형 노드 그룹 | — | — | min=0 설정 후 수동/스케줄 조정 가능. 자동 프로비저닝 없음 | **대안으로 비교** |
| EKS Auto Mode | — | 인스턴스별 관리 수수료 추가(예시 c6a.2xlarge $0.306/h에 $0.03672/h). GPU time-slicing 미지원 | 운영 단순. 수수료가 붙음 | **대안으로 비교** |

비용 관련 확인 사실

| 항목 | 값 | 출처 성격 |
|---|---|---|
| EKS 컨트롤 플레인 | $0.10/h (표준 지원), $0.60/h (연장 지원) | AWS 공식 |
| g6.xlarge Seoul 온디맨드 | $0.9896/h (L4 24GB, 4 vCPU, 16GiB) | **제3자(ec2.shop)**, AWS 공식 미확인 |
| g5.xlarge Seoul 온디맨드 | $1.237/h (A10G 24GB), Spot $0.5006 | **제3자(ec2.shop)**, AWS 공식 미확인 |
| g4dn.xlarge Seoul 온디맨드 | $0.647/h (T4 16GB) | **제3자(ec2.shop)**, AWS 공식 미확인 |
| L4 스펙 | 24GB, 300 GB/s, FP8 지원, 72W | NVIDIA 공식 |
| A10(A10G 계열) 스펙 | 24GB GDDR6, 600 GB/s, BF16 125 TFLOPS, FP8 언급 없음 | NVIDIA 공식 (AWS A10G는 변형이므로 수치 차이 가능, 미확인) |

- ec2.shop 응답은 g6e.xlarge GPU를 "L4 48GB"로 표기했다(실제 g6e는 L40S 계열로 알려져 있음, 이 문서에서는 미확인). 데이터 품질에 오류가 있으므로 Seoul 가격은 AWS Pricing Calculator로 재확인해야 한다.
- 호출 측이 제시한 g6.xlarge $0.99/h, g5.xlarge $1.24/h는 위 제3자 값과 일치한다.

**선택 이유 / 제외 이유**

- g6(L4) vs g5(A10G) 판단
  - 시간당 가격은 g6가 낮다(제3자 기준 약 20% 차이).
  - 메모리 대역폭은 A10이 2배다(600 vs 300 GB/s). 판단: 소형 모델의 decode는 메모리 대역폭에 크게 좌우되므로, g5가 토큰 처리량에서 앞설 가능성이 있다(예측, 실측 필요).
  - 따라서 "시간당 가격"이 아니라 "인시던트 분석 1건당 비용 = 시간당 가격 ÷ 시간당 처리 건수"로 고르는 것이 계획서 지표와 맞는다. 첫 주에 두 인스턴스에서 같은 부하로 1~2시간 측정하는 것을 권장한다.
  - L4는 FP8을 지원한다. FP8 양자화 서빙을 비교 실험으로 넣을 수 있다.
- device plugin 채택, DRA 미채택: AWS가 신규 배포에 DRA를 권장하는 것은 확인했다. 다만 이 프로젝트는 GPU 1장을 Pod 1개가 독점하므로 DRA의 이점(공유, 유연 할당)이 없다. "권장 사항을 알고도 단순성을 택했다"는 내용을 ADR에 남긴다.
- GPU Operator 제외: EKS AMI가 이미 드라이버와 toolkit을 제공한다. Operator를 쓰면 그 기능을 끄고 나머지만 써야 해서 구성 요소만 늘어난다.
- Karpenter 채택
  - 판단: 비용의 대부분은 GPU 노드의 유휴 시간이다. vLLM Deployment replicas를 0으로 만들면 Karpenter가 빈 노드를 지운다.
  - 실험 시간대에만 1로 올리는 CronJob(또는 수동 스크립트)이면 scale-to-zero가 된다.
  - 콜드스타트(노드 부팅 + 이미지 pull + 모델 로드) 시간은 미측정이다. S4 장애 시나리오의 "모델 복구 시간"으로 측정하면 지표가 하나 늘어난다.
- 비용 계산값(예측 아님, 단순 산술이며 실제 청구액 아님)
  - EKS 컨트롤 플레인을 상시 운영하면 $0.10 × 730h = 월 $73.
  - g6.xlarge를 하루 8시간씩 20일 켜면 $0.9896 × 160h ≈ $158(제3자 단가 기준).

출처
- https://docs.aws.amazon.com/eks/latest/userguide/ml-eks-optimized-ami.html
- https://docs.aws.amazon.com/eks/latest/userguide/device-management-nvidia.html
- https://github.com/NVIDIA/dcgm-exporter
- https://karpenter.sh/docs/concepts/disruption/
- https://aws.amazon.com/eks/pricing/
- https://ec2.shop?region=ap-northeast-2 (제3자, JSON 응답으로 조회)
- https://www.nvidia.com/en-us/data-center/l4/
- https://www.nvidia.com/en-us/data-center/products/a10-gpu/

---

## 10. 메모리 계산값 (Qwen3-4B-Instruct-2507, bf16)

config.json 값: 36층, KV head 8개, head_dim 128, bf16.

| 항목 | 계산값 | 식 |
|---|---|---|
| 가중치 | 약 8.0 GB | 4.0B × 2바이트 |
| 토큰당 KV cache | 147,456 바이트 (144 KiB) | 2(K,V) × 36 × 8 × 128 × 2바이트 |
| 8K 토큰 시퀀스 1개 KV | 약 1.125 GiB | 8,192 × 144 KiB |

- 위 값은 산술 계산이다. vLLM 런타임 오버헤드(CUDA graph, 활성화 메모리, LoRA 슬롯)는 포함하지 않았다.
- 판단: 계획서처럼 컨텍스트를 RAG 근거 포함 8K~16K로 제한하면, 24GB GPU에서 KV cache 여유가 충분하다(예측). 모델 카드도 OOM 시 컨텍스트를 32,768로 줄이라고 권한다. `--max-model-len`은 반드시 명시한다.

---

## 11. 미확인 목록

1. AWS 공식 가격표 기준 Seoul(ap-northeast-2) g6.xlarge·g5.xlarge 온디맨드/Spot 가격. 이 문서의 값은 제3자 ec2.shop이며 GPU 표기 오류가 있었다.
2. AWS A10G의 정확한 스펙(NVIDIA A10과 차이). 이 문서는 A10 공식 스펙만 확인했다.
3. 순수 HF PEFT/TRL로 Qwen3-4B를 bf16 LoRA / QLoRA 학습할 때의 실제 VRAM. Unsloth 표(3B 8GB, 7B 19GB 등)는 Unsloth 최적화 기준 최소값이다.
4. PEFT/bitsandbytes의 Qwen3.5 Gated DeltaNet 층 4-bit 양자화 정확도 문제의 1차 원인. Unsloth는 "양자화 오차"만 언급했다.
5. QLoRA(4-bit 베이스)로 학습한 어댑터를 bf16 베이스에 올려 서빙할 때의 성능 차이. 이 프로젝트에서 실측해야 한다.
6. g6(L4)와 g5(A10G)의 vLLM 처리량·TTFT 차이. 실측해야 한다.
7. Qwen4 소형(≤9B) 모델 공개 여부. 검색 결과로는 Qwen4-35B-A3B만 보였고 해당 페이지는 직접 열지 않았다.
8. Llama 4 계열 소형(≤9B) 공개 모델 존재 여부.
9. Kakao Kanana-2 텍스트 모델의 vLLM 지원 여부와 Kanana Open License 전문 조건.
10. EXAONE 4.0 "더 유연한 라이선스" 업데이트 이후에도 NC가 유지되는지(모델 카드에 NC 명칭이 남아 있음).
11. CTIBench 데이터·코드 라이선스 종류, PurpleLlama CybersecurityBenchmarks LICENSE 종류.
12. LMDeploy, NVIDIA device plugin, GPU Operator, Karpenter, Prometheus, DVC의 라이선스(이 조사에서 원문을 열지 않았다).
13. Langfuse 코어의 MIT 범위. Langfuse 자체 페이지에서는 라이선스 명칭을 확인하지 못했다.
14. LiteLLM 코어 라이선스 명칭, 그리고 1.107.0 관련 두 번째 사고 보도의 연도·사실관계(제3자 보도만 있고 열지 않았다).
15. Ollama의 다중 LoRA·JSON schema·Prometheus 지원 여부(저장소 첫 페이지에 언급 없음).
16. vLLM 한 인스턴스에서 생성 모델과 pooling 모델을 동시에 서빙할 수 있는지(문서에 없음).
17. KURE-v1의 영어 보안 문서 검색 성능.
18. 콜드스타트 시간(노드 부팅 + 이미지 pull + 모델 로드). 실측해야 한다.
19. KEDA 기반 scale-to-zero 구체 설정. KServe 릴리스 노트의 "direct KEDA scaling" 언급만 확인했다.
20. GitHub 릴리스 페이지에 연도가 표시되지 않은 항목(vLLM v0.35.0, TRL v1.20.0, PEFT v0.22.0, TEI v1.10.1, KServe v0.21.0, LMDeploy v0.18.0, TensorRT-LLM v1.3.0)의 정확한 연도. 조사일 기준 최근 릴리스로 보이지만 연도는 페이지에서 확인하지 못했다.
