"""PEFT LoRA 어댑터(safetensors, fp32)를 llama.cpp가 읽는 GGUF로 옮긴다. 값은 바꾸지 않는다. 표준 라이브러리만 쓴다.

사용: python experiments/probe-attack-or-benign/to_gguf.py <어댑터 폴더> <새 파일.gguf>
"""

import json
import re
import struct
import sys
from pathlib import Path

NAMES = {
    "q_proj": "attn_q",
    "k_proj": "attn_k",
    "v_proj": "attn_v",
    "o_proj": "attn_output",
    "gate_proj": "ffn_gate",
    "up_proj": "ffn_up",
    "down_proj": "ffn_down",
}
STRING, FLOAT = 8, 6
ALIGN = 32


def text(value: str) -> bytes:
    raw = value.encode()
    return struct.pack("<Q", len(raw)) + raw


def padded(raw: bytes) -> bytes:
    return raw + b"\0" * (-len(raw) % ALIGN)


def tensors(path: Path) -> list[tuple[str, list[int], bytes]]:
    raw = path.read_bytes()
    size = struct.unpack("<Q", raw[:8])[0]
    found = []
    for name, info in json.loads(raw[8 : 8 + size]).items():
        if name == "__metadata__":
            continue
        match = re.search(r"layers\.(\d+)\.\w+\.(\w+)\.lora_([AB])\.weight$", name)
        if not match or info["dtype"] != "F32":
            raise ValueError(f"옮길 줄 모르는 텐서: {name} {info['dtype']}")
        start, end = (8 + size + offset for offset in info["data_offsets"])
        side = match[3].lower()
        found.append((f"blk.{match[1]}.{NAMES[match[2]]}.weight.lora_{side}", info["shape"], raw[start:end]))
    return sorted(found)


def main() -> None:
    source, target = Path(sys.argv[1]), Path(sys.argv[2])
    config = json.loads((source / "adapter_config.json").read_text(encoding="utf-8"))
    if config["use_rslora"] or config["use_dora"] or config["bias"] != "none":
        raise ValueError("보통의 LoRA만 옮긴다")
    fields = [
        ("general.architecture", STRING, text("qwen3")),
        ("general.type", STRING, text("adapter")),
        ("adapter.type", STRING, text("lora")),
        ("adapter.lora.alpha", FLOAT, struct.pack("<f", config["lora_alpha"])),
    ]
    found = tensors(source / "adapter_model.safetensors")
    head = b"GGUF" + struct.pack("<IQQ", 3, len(found), len(fields))
    head += b"".join(text(name) + struct.pack("<I", kind) + value for name, kind, value in fields)
    offset = 0
    for name, shape, raw in found:
        head += text(name) + struct.pack("<I", 2) + struct.pack("<QQ", *reversed(shape)) + struct.pack("<IQ", 0, offset)
        offset += len(padded(raw))
    with target.open("wb") as file:
        file.write(padded(head))
        for _, _, raw in found:
            file.write(padded(raw))
    print(f"텐서 {len(found)}개")


if __name__ == "__main__":
    main()
