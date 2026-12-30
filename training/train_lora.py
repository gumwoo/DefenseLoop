"""LoRA 학습. train은 레코드 8건으로 학습이 돌아가는지만 보고, fit은 레코드 전부로 학습한다. 둘 다 메모리를 잰다.

통과 기준은 train이 experiments/run-qlora-local/README.md에, fit이 experiments/run-lora-gpu/README.md에 있다.
개인 PC에서는 저장소 루트에서 실행한다. 클라우드 GPU에서는 training/gpu-round.sh가 부른다.
  just qlora-download <프리셋>        # 모델을 받는다
  just qlora-check <프리셋> <새 폴더> # train으로 학습하고, 새 프로세스에서 어댑터를 다시 불러 견준다

download만 네트워크를 쓴다. 학습 라이브러리는 함수 안에서 불러온다. 그래서 테스트는 에이전트 환경에서 돈다.
"""

# 학습 라이브러리는 에이전트 환경에 없다.
# mypy: disable-error-code="import-not-found,import-untyped"

import argparse
import hashlib
import json
import math
import os
import statistics
import subprocess
import sys
import time
from collections import Counter, defaultdict
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

Record = dict[str, Any]
Tokens = tuple[list[int], list[int]]  # 프롬프트, 프롬프트와 답


@dataclass(frozen=True)
class Preset:
    model: str
    revision: str
    dtype: str  # 4비트가 아닌 부분과 계산의 정밀도
    four_bit: bool = True  # 거짓이면 QLoRA가 아니라 LoRA


PRESETS = {
    # GTX 16 계열은 bf16을 흉내만 내고, fp16에서는 Qwen의 값이 넘칠 수 있다. 그래서 fp32로 돌린다.
    "desktop-0.6b": Preset("Qwen/Qwen3-0.6B", "c1899de289a04d12100db370d81485cdf75e47ca", "fp32"),
    "laptop-4b": Preset("Qwen/Qwen3-4B-Instruct-2507", "cdbee75f17c01a7cc42f958dc650907174af0554", "bf16"),
    "cloud-4b": Preset(
        "Qwen/Qwen3-4B-Instruct-2507", "cdbee75f17c01a7cc42f958dc650907174af0554", "bf16", four_bit=False
    ),
}
# 작은 모델로 돌릴 때도 대화 형식은 에이전트가 쓰는 모델의 것이다. Qwen3-0.6B의 템플릿은 thinking 부분이 다르다.
TOKENIZER = PRESETS["laptop-4b"]
# config.json이 없으면 AutoTokenizer가 멈춘다.
TOKENIZER_FILES = ["config.json", "tokenizer.json", "tokenizer_config.json", "vocab.json", "merges.txt"]
MODEL_FILES = ["config.json", "generation_config.json", "model.safetensors.index.json", "*.safetensors"]
SHA256 = {
    "Qwen/Qwen3-0.6B": {
        "model.safetensors": "f47f71177f32bcd101b7573ec9171e6a57f4f4d31148d38e382306f42996874b",
    },
    "Qwen/Qwen3-4B-Instruct-2507": {
        "tokenizer.json": "aeb13307a71acd8fe81861d94ad54ab689df773318809eed3cbe794b4492dae4",
        "model-00001-of-00003.safetensors": "75311d91bb08cf0b882913da464a1e722a31fb44db35208663487efb7a3d8ed6",
        "model-00002-of-00003.safetensors": "0b48adbb1f60e901153d91907ba11ce63bd4b8b584482e730f48808d055dfba1",
        "model-00003-of-00003.safetensors": "7dd39ccca5e4de123c74c14af44c9bf2eb75df33b4614382af0134528e060d5d",
    },
}


@dataclass(frozen=True)
class Plan:
    epochs: int
    accumulation: int  # 레코드를 이만큼 모아 한 걸음
    scheduler: str
    warmup: float  # 학습률을 올리는 데 쓰는 걸음의 몫


CHECK = Plan(epochs=5, accumulation=1, scheduler="constant", warmup=0)
# 값을 고른 이유는 experiments/run-lora-gpu/README.md에, epoch를 3에서 6으로 늘린 이유는
# experiments/run-retrain-gpu/README.md에 있다.
FULL = Plan(epochs=6, accumulation=8, scheduler="linear", warmup=0.1)
RECORDS = 8  # train이 쓰는 레코드 수
VALIDATION_SHARE = 0.1  # fit이 검증용으로 떼는 몫
# 검증용 그룹을 고르는 레코드. 뒤 버전에 데이터를 더해도 같은 레코드로 재려고 하나로 고정한다.
VALIDATION_FROM = Path(__file__).parent / "s1-v3" / "records.jsonl"
LEARNING_RATE = 2e-4
RANK = 16  # vLLM의 max_lora_rank 기본값
TARGETS = ["q_proj", "k_proj", "v_proj", "o_proj", "gate_proj", "up_proj", "down_proj"]
# Windows에는 Triton이 없어 TRL이 손실을 모든 위치에서 계산한다. 기본값(4096)이면 이 계산에만 4GB쯤 든다.
LOSS_TOKENS = 256
ANSWER_TOKENS = 300  # 어댑터에게 물을 때 답의 한도. 끝 표시까지 센다
SAME = 0.01  # 저장 전후 로그 확률의 차이를 이만큼까지 같다고 본다


def read_records(path: Path) -> list[Record]:
    with path.open(encoding="utf-8") as lines:
        return [json.loads(line) for line in lines]


def kind(record: Record) -> tuple[str, str]:
    answer = json.loads(record["completion"][0]["content"])
    return answer["incidentType"], answer["templateId"]


def choose(records: Sequence[Record], lengths: Sequence[int], count: int) -> list[int]:
    """가장 긴 것을 먼저 넣고, 나머지는 정답의 종류를 돌아가며 긴 것부터 고른다. 돌려주는 것은 레코드의 위치다."""
    by_length = sorted(range(len(records)), key=lambda i: (-lengths[i], i))
    groups: dict[tuple[str, str], list[int]] = defaultdict(list)
    for i in by_length[1:]:
        groups[kind(records[i])].append(i)
    chosen = by_length[:1]
    while len(chosen) < min(count, len(records)):
        for key in sorted(groups):
            if groups[key] and len(chosen) < count:
                chosen.append(groups[key].pop(0))
    return chosen


def groups_of(records: Sequence[Record], source: Sequence[Record]) -> list[str]:
    """내보낸 레코드마다의 그룹. 내보낸 파일에는 그룹이 없어, 순서가 같은 원래 레코드(records.jsonl)에서 읽는다."""
    answers = [json.loads(record["completion"][0]["content"]) for record in records]
    if len(records) != len(source) or any(
        row["answer"].get(name) != value
        for said, row in zip(answers, source, strict=True)
        for name, value in said.items()
    ):
        raise SystemExit("내보낸 파일과 원래 레코드가 서로 다른 판이다.")
    return [row["group"] for row in source]


def hold_out(groups: Sequence[str], base: Sequence[str]) -> list[int]:
    """검증용 레코드의 위치. 그룹은 통째로만 옮긴다.

    그룹은 base(VALIDATION_FROM의 그룹)에서 고른다. 해시 순서로 보면서 정한 몫을 넘지 않는 그룹을 담는다.
    """
    room = round(len(base) * VALIDATION_SHARE)
    sizes, held = Counter(base), set()
    for group in sorted(sizes, key=lambda name: hashlib.sha256(name.encode()).hexdigest()):
        if sizes[group] <= room:
            held.add(group)
            room -= sizes[group]
    return [i for i, group in enumerate(groups) if group in held]


def answer_only(row: Record, tokens: Tokens) -> bool:
    """학습에 들어갈 토큰이 자르지 않은 그대로이고, 손실을 답에서만 계산하는지 본다."""
    prompt, whole = tokens
    labels = [-100] * len(prompt) + whole[len(prompt) :]
    return whole[: len(prompt)] == prompt and row["input_ids"] == whole and row["labels"] == labels


def adapter_problems(config: Record) -> list[str]:
    """배포에 쓰는 vLLM 0.35.0이 읽지 못하는 설정을 찾는다(vllm/config/lora.py, vllm/lora/peft_helper.py)."""
    problems = []
    if config["r"] > 16:
        problems.append("r이 max_lora_rank 기본값 16보다 크다")
    if config.get("bias", "none") != "none":
        problems.append("bias")
    problems += [name for name in ("modules_to_save", "use_dora", "lora_bias") if config.get(name)]
    if isinstance(config.get("init_lora_weights"), str):
        problems.append("init_lora_weights")
    if set(config["target_modules"]) != set(TARGETS):
        problems.append("target_modules")
    return problems


def judge(trained: Record, reloaded: Record) -> dict[str, bool]:
    """돌리기 전에 정한 기준으로 판정한다."""
    settings, used = trained["settings"], trained["data"]["used"]
    losses, validation = trained["losses"], trained["validationLosses"]
    steps = math.ceil(used / settings["accumulation"]) * settings["epochs"]
    finite = all(math.isfinite(value) for value in [*losses, *trained["gradNorms"], *validation])
    whole = finite and len(losses) == len(trained["gradNorms"]) == steps
    if validation:
        whole = whole and len(validation) == settings["epochs"] + 1
        learned = {"검증 손실이 학습하기 전보다 낮음": whole and min(validation[1:]) < validation[0]}
    else:
        epoch = steps // settings["epochs"]
        learned = {
            "마지막 에폭의 손실이 첫 에폭의 절반 이하": whole
            and statistics.fmean(losses[-epoch:]) <= statistics.fmean(losses[:epoch]) / 2
        }
    before, after = trained["withAdapter"], reloaded["withAdapter"]
    gap = [abs(a - b) for a, b in zip(before["logprobs"], after["logprobs"], strict=True)]
    return {
        "레코드가 빠지지 않음": trained["trainedRecords"] == used,
        "답에서만 손실을 계산": trained["answerOnly"],
        "LoRA만 학습": trained["onlyLora"],
        "NaN 없이 끝까지 돎": whole,
        **learned,
        "VRAM 안에 들어감": trained["memory"]["vramReservedPeakGB"] <= trained["environment"]["vramFreeGB"],
        "vLLM이 읽을 수 있는 설정": not trained["adapterProblems"],
        "어댑터가 답을 바꿈": statistics.fmean(before["logprobs"])
        > statistics.fmean(trained["withoutAdapter"]["logprobs"]) + SAME,
        "다시 불러도 같은 답": all(value <= SAME for value in gap) and before["text"] == after["text"],
    }


def token_ids(tokenizer: Any, record: Record) -> Tokens:
    prompt = tokenizer.apply_chat_template(record["prompt"], add_generation_prompt=True, return_dict=False)
    whole = tokenizer.apply_chat_template(record["prompt"] + record["completion"], return_dict=False)
    return list(prompt), list(whole)


def load_tokenizer() -> Any:
    from transformers import AutoTokenizer

    return AutoTokenizer.from_pretrained(TOKENIZER.model, revision=TOKENIZER.revision)


def load_base(preset: Preset) -> Any:
    import torch
    from transformers import AutoModelForCausalLM, BitsAndBytesConfig

    # 기본값은 흉내만 내는 GPU에서도 참이다.
    if preset.dtype == "bf16" and not torch.cuda.is_bf16_supported(including_emulation=False):
        raise SystemExit("이 GPU는 bf16을 계산하지 못한다. fp32 프리셋을 쓴다.")
    dtype = {"fp32": torch.float32, "bf16": torch.bfloat16}[preset.dtype]
    quantization = None
    if preset.four_bit:
        quantization = BitsAndBytesConfig(
            load_in_4bit=True, bnb_4bit_quant_type="nf4", bnb_4bit_use_double_quant=True, bnb_4bit_compute_dtype=dtype
        )
    return AutoModelForCausalLM.from_pretrained(
        preset.model, revision=preset.revision, dtype=dtype, quantization_config=quantization, device_map={"": 0}
    )


def environment() -> Record:
    import platform
    from importlib.metadata import version

    import psutil
    import torch

    free, total = torch.cuda.mem_get_info()
    return {
        "python": platform.python_version(),
        "packages": {
            name: version(name) for name in ("torch", "transformers", "peft", "trl", "bitsandbytes", "accelerate")
        },
        "gpu": torch.cuda.get_device_name(),
        "vramTotalGB": total / 1e9,
        "vramFreeGB": free / 1e9,
        "ramTotalGB": psutil.virtual_memory().total / 1e9,
        "ramFreeGB": psutil.virtual_memory().available / 1e9,
    }


def host_memory() -> Record:
    """이 프로세스가 지금까지 가장 많이 쓴 RAM. 커밋은 Windows에만 있다."""
    if sys.platform == "win32":
        import psutil

        process = psutil.Process().memory_info()
        return {"ramPeakGB": process.peak_wset / 1e9, "commitPeakGB": process.peak_pagefile / 1e9}
    import resource

    return {"ramPeakGB": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * 1024 / 1e9}


def memory() -> Record:
    """이 프로세스가 지금까지 가장 많이 쓴 양."""
    import torch

    return {
        "vramAllocatedPeakGB": torch.cuda.max_memory_allocated() / 1e9,
        "vramReservedPeakGB": torch.cuda.max_memory_reserved() / 1e9,
        **host_memory(),
    }


def answer(model: Any, tokenizer: Any, tokens: Tokens) -> Record:
    """정답의 토큰마다 로그 확률을 재고, 같은 프롬프트에 스스로 답하게 한다."""
    import torch

    prompt, whole = tokens
    count = len(whole) - len(prompt)
    model.eval()
    with torch.inference_mode():
        # 학습 도구가 모델의 use_cache를 꺼 둔다. 다시 부른 모델도 같은 길로 계산하게 정해 준다.
        ids = torch.tensor([whole], device="cuda")
        logits = model(input_ids=ids, logits_to_keep=count + 1, use_cache=False).logits[0, :-1].float()
        logprobs = logits.log_softmax(-1).gather(-1, ids[0, -count:, None])[:, 0]
        asked = torch.tensor([prompt], device="cuda")
        made = model.generate(
            input_ids=asked, attention_mask=torch.ones_like(asked), max_new_tokens=ANSWER_TOKENS, do_sample=False
        )
    return {"logprobs": logprobs.tolist(), "text": tokenizer.decode(made[0, len(prompt) :])}


def train(preset: Preset, data: Path, out: Path, source: Path | None = None) -> None:
    """어디서 멈추든 그때까지의 기록을 남긴다."""
    commit = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=Path(__file__).parent, capture_output=True, text=True, check=True
    )
    result: Record = {"preset": asdict(preset), "commit": commit.stdout.strip()}
    try:
        learn(preset, data, out, result, source)
    except Exception as error:
        result["error"] = f"{type(error).__name__}: {error}"
        raise
    finally:
        write(out / "train.json", result)


def learn(preset: Preset, data: Path, out: Path, result: Record, source: Path | None) -> None:
    """source(그룹이 적힌 원래 레코드)를 주면 검증용을 떼고 나머지로 학습한다. 주지 않으면 몇 건만 골라 외우게 한다."""
    import torch
    from datasets import Dataset
    from peft import LoraConfig
    from safetensors.torch import load_file
    from transformers import TrainerCallback
    from trl import SFTConfig, SFTTrainer
    from trl.kernels import chunked_logprob

    records = read_records(data)
    tokenizer = load_tokenizer()
    tokens = [token_ids(tokenizer, record) for record in records]
    lengths = [len(whole) for _, whole in tokens]
    if max(len(whole) - len(prompt) for prompt, whole in tokens) > ANSWER_TOKENS:
        raise SystemExit("ANSWER_TOKENS보다 긴 답이 있다. 학습이 잘 돼도 마지막 확인에서 답이 잘려 실패한다.")
    held: list[int] = []
    if source:
        plan, groups = FULL, groups_of(records, read_records(source))
        held = hold_out(groups, [row["group"] for row in read_records(VALIDATION_FROM)])
        chosen = [i for i in range(len(records)) if i not in held]
        probe = max(held, key=lambda i: lengths[i])
        manifest = json.loads((source.parent / "manifest.json").read_text(encoding="utf-8"))
        about = {
            "version": manifest["version"],
            "validation": [{"group": name, "records": n} for name, n in Counter(groups[i] for i in held).items()],
        }
    else:
        plan, chosen = CHECK, choose(records, lengths, RECORDS)
        probe = chosen[0]
        about = {"chosen": [{"index": i, "tokens": lengths[i], "answer": kind(records[i])} for i in chosen]}
    result |= {
        "settings": {**asdict(plan), "learningRate": LEARNING_RATE, "rank": RANK, "lossTokens": LOSS_TOKENS},
        "data": {
            "sha256": hashlib.sha256(data.read_bytes()).hexdigest(),
            "records": len(records),
            "tokens": {"min": min(lengths), "median": statistics.median(lengths), "max": max(lengths)},
            "used": len(chosen),
            "probe": probe,
            **about,
        },
        "environment": environment(),
    }

    model = load_base(preset)
    result["memoryAfterLoad"] = memory()
    seconds: list[float] = []

    class Clock(TrainerCallback):  # type: ignore[misc]
        def on_step_begin(self, *_: Any, **__: Any) -> None:
            self.start = time.perf_counter()

        def on_step_end(self, *_: Any, **__: Any) -> None:
            torch.cuda.synchronize()
            seconds.append(time.perf_counter() - self.start)

        def on_log(self, _: Any, __: Any, control: Any, logs: Record, **___: Any) -> None:
            if not math.isfinite(logs.get("loss", 0)):
                control.should_training_stop = True  # 남은 걸음은 GPU 요금만 쓴다

    if not hasattr(chunked_logprob, "TOKEN_CHUNK_SIZE"):
        raise SystemExit("TRL의 손실 계산이 바뀌었다. LOSS_TOKENS를 다시 맞춘다.")
    chunked_logprob.TOKEN_CHUNK_SIZE = LOSS_TOKENS
    # 에폭마다 검증 손실을 재고, 끝나면 가장 낮은 에폭의 어댑터로 되돌린다.
    keeping: Record = {"save_strategy": "no"}
    if held:
        keeping = {
            "eval_strategy": "epoch",
            "eval_on_start": True,
            "per_device_eval_batch_size": 1,
            "save_strategy": "epoch",
            "save_only_model": True,
            "load_best_model_at_end": True,
            "metric_for_best_model": "eval_loss",
        }
    trainer = SFTTrainer(
        model=model,
        args=SFTConfig(
            output_dir=str(out / "trainer"),
            num_train_epochs=plan.epochs,
            per_device_train_batch_size=1,
            gradient_accumulation_steps=plan.accumulation,
            learning_rate=LEARNING_RATE,
            lr_scheduler_type=plan.scheduler,
            warmup_steps=plan.warmup,
            bf16=preset.dtype == "bf16",  # 주지 않으면 TRL이 켠다
            max_length=None,  # 기본값 1024는 답이 잘린 레코드를 말없이 버린다
            completion_only_loss=True,
            logging_steps=1,
            logging_nan_inf_filter=False,  # 기본값이면 NaN 손실이 0으로 적힌다(걸음마다 적을 때)
            disable_tqdm=True,  # 진행 막대가 섞이면 journalctl이 손실을 적은 줄을 보여 주지 않는다
            report_to="none",
            seed=0,
            **keeping,
        ),
        train_dataset=Dataset.from_list([records[i] for i in chosen]),
        eval_dataset=Dataset.from_list([records[i] for i in held]) if held else None,
        processing_class=tokenizer,
        peft_config=LoraConfig(r=RANK, lora_alpha=RANK * 2, target_modules=TARGETS, task_type="CAUSAL_LM"),
        callbacks=[Clock()],
    )
    rows = list(trainer.train_dataset)
    result["trainedRecords"] = len(rows)
    result["answerOnly"] = len(rows) == len(chosen) and all(
        answer_only(row, tokens[i]) for row, i in zip(rows, chosen, strict=True)
    )
    result["onlyLora"] = all("lora_" in name for name, p in trainer.model.named_parameters() if p.requires_grad)
    try:
        trainer.train()
    finally:
        result["memory"] = memory()
    logs = trainer.state.log_history
    result["losses"] = [log["loss"] for log in logs if "loss" in log]
    result["gradNorms"] = [float(log["grad_norm"]) for log in logs if "grad_norm" in log]
    result["validationLosses"] = [log["eval_loss"] for log in logs if "eval_loss" in log]
    result["stepSeconds"] = seconds

    trainer.save_model(str(out / "adapter"))
    weights = load_file(out / "adapter" / "adapter_model.safetensors")
    config = json.loads((out / "adapter" / "adapter_config.json").read_text(encoding="utf-8"))
    result["adapterProblems"] = adapter_problems(config)
    result["adapterParameters"] = sum(weight.numel() for weight in weights.values())
    # 학습할 때 씌운 자동 정밀도 변환을 벗겨야 다시 부른 모델과 같은 계산이 된다.
    model = trainer.accelerator.unwrap_model(trainer.model, keep_fp32_wrapper=False)
    result["withAdapter"] = answer(model, tokenizer, tokens[probe])
    with model.disable_adapter():
        result["withoutAdapter"] = answer(model, tokenizer, tokens[probe])


def reload(preset: Preset, data: Path, out: Path) -> None:
    """새 프로세스에서 어댑터를 다시 불러, 저장하기 전과 견주고 결과를 한 파일에 적는다."""
    import torch
    from peft import PeftModel
    from safetensors.torch import load_file

    trained = json.loads((out / "train.json").read_text(encoding="utf-8"))
    if trained["preset"] != asdict(preset):
        raise SystemExit("학습할 때와 프리셋이 다르다.")
    tokenizer = load_tokenizer()
    record = read_records(data)[trained["data"]["probe"]]
    # 저장한 정밀도 그대로 읽는다. 참이면 bf16 어댑터를 fp32로 바꾸고, 거짓이면 fp32 어댑터를 모델의 정밀도로 낮춘다.
    weights = load_file(out / "adapter" / "adapter_model.safetensors")
    full = all(weight.dtype == torch.float32 for weight in weights.values())
    model = PeftModel.from_pretrained(load_base(preset), out / "adapter", autocast_adapter_dtype=full)
    reloaded: Record = {"withAdapter": answer(model, tokenizer, token_ids(tokenizer, record)), "memory": memory()}
    checks = judge(trained, reloaded)
    write(out / "result.json", {"checks": checks, "train": trained, "reload": reloaded})
    for name, passed in checks.items():
        print("통과" if passed else "실패", name)
    if not all(checks.values()):
        raise SystemExit(1)


def download(preset: Preset) -> None:
    """고정한 리비전의 파일만 받고 해시를 대조한다."""
    from huggingface_hub import snapshot_download

    for source, patterns in ((TOKENIZER, TOKENIZER_FILES), (preset, MODEL_FILES)):
        folder = Path(snapshot_download(source.model, revision=source.revision, allow_patterns=patterns))
        for name, expected in SHA256[source.model].items():
            if any(Path(name).match(pattern) for pattern in patterns):
                with (folder / name).open("rb") as file:
                    if hashlib.file_digest(file, "sha256").hexdigest() != expected:
                        raise SystemExit(f"{source.model}의 {name}이 고정한 해시와 다르다.")
        print(folder)


def write(path: Path, value: Record) -> None:
    path.write_text(json.dumps(value, ensure_ascii=False, indent=1) + "\n", encoding="utf-8", newline="\n")


def main() -> None:
    parser = argparse.ArgumentParser(description="LoRA 학습")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("download", help="모델을 받는다").add_argument("preset", choices=PRESETS)
    for name, text in (
        ("train", "레코드 8건으로 학습이 돌아가는지 본다"),
        ("fit", "레코드 전부로 학습한다"),
        ("reload", "어댑터를 다시 불러 견준다"),
    ):
        command = commands.add_parser(name, help=text)
        command.add_argument("preset", choices=PRESETS)
        command.add_argument("data", type=Path, help="just training-export로 만든 파일")
        command.add_argument("out", type=Path)
        if name == "fit":
            command.add_argument("source", type=Path, help="data를 만든 레코드. 예: training/s1-v2/records.jsonl")
    args = parser.parse_args()
    os.environ["HF_HUB_DISABLE_TELEMETRY"] = "1"
    preset = PRESETS[args.preset]
    if args.command == "download":
        download(preset)
        return
    os.environ["HF_HUB_OFFLINE"] = "1"
    # 기본값은 고정하지 않은 연산 코드를 Hub에서 받아 쓴다.
    os.environ["USE_HUB_KERNELS"] = "NO"
    if args.command == "reload":
        reload(preset, args.data, args.out)
    else:
        train(preset, args.data, args.out, getattr(args, "source", None))


if __name__ == "__main__":
    main()
