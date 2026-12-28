"""정해 둔 리비전의 모델 파일을 받아 해시를 확인한다. 표준 라이브러리만 쓴다.

python download.py <볼륨 경로>

해시는 Hugging Face의 파일 목록에 있는 값이다. 큰 파일은 SHA-256, 작은 파일은 git의 blob 해시(SHA-1)로 적혀 있다.
Qwen의 SHA-256은 학습에 쓴 파일과 같다(training/train_lora.py).
"""

import hashlib
import sys
import urllib.request
from pathlib import Path

CHUNK = 1 << 20

MODELS = {
    "Qwen3-4B-Instruct-2507": (
        "Qwen/Qwen3-4B-Instruct-2507",
        "cdbee75f17c01a7cc42f958dc650907174af0554",
        {
            "config.json": "6988f134db143052042f2bd6e0c897bc6a605189",
            "generation_config.json": "432531a002c181a19de338313d2375e9d7494d7e",
            "merges.txt": "20024bfe7c83998e9aeaf98a0cd6a2ce6306c2f0",
            "model-00001-of-00003.safetensors": "75311d91bb08cf0b882913da464a1e722a31fb44db35208663487efb7a3d8ed6",
            "model-00002-of-00003.safetensors": "0b48adbb1f60e901153d91907ba11ce63bd4b8b584482e730f48808d055dfba1",
            "model-00003-of-00003.safetensors": "7dd39ccca5e4de123c74c14af44c9bf2eb75df33b4614382af0134528e060d5d",
            "model.safetensors.index.json": "4747b0297d3109f14db49886972e3369c9a00b2a",
            "tokenizer.json": "aeb13307a71acd8fe81861d94ad54ab689df773318809eed3cbe794b4492dae4",
            "tokenizer_config.json": "51c1be0d9192e7f6e6596de71d0f07d58fbc32ac",
            "vocab.json": "4783fe10ac3adce15ac8f358ef5462739852c569",
        },
    ),
    # TEI의 CPU 이미지는 ONNX 파일을 읽는다. 같은 크기의 pytorch_model.bin은 받지 않는다.
    "bge-m3": (
        "BAAI/bge-m3",
        "5617a9f61b028005a4858fdac845db406aefb181",
        {
            "1_Pooling/config.json": "9bd85925f325e25246d94c4918dc02ab98f2a1b7",
            "config.json": "e6eda1c72da8f9dc30fdd9b69c73d35af3b7a7ad",
            "config_sentence_transformers.json": "1fba91c78a6c8e17227058ab6d4d3acb5d8630a9",
            "modules.json": "952a9b81c0bfd99800fabf352f69c7ccd46c5e43",
            "onnx/Constant_7_attr__value": "3cdc05e5f550d8bd136f28efcea0ad5e6b4169c8",
            "onnx/model.onnx": "f84251230831afb359ab26d9fd37d5936d4d9bb5d1d5410e66442f630f24435b",
            "onnx/model.onnx_data": "1eebfb28493f67bba03ce0ef64bfdc7fc5a3bd9d7493f818bb1d78cd798416b4",
            "sentence_bert_config.json": "0140ba1eac83a3c9b857d64baba91969d988624b",
            "tokenizer.json": "21106b6d7dab2952c1d496fb21d5dc9db75c28ed361a05f5020bbba27810dd08",
        },
    ),
}


def digest(path: Path, expected: str) -> str:
    """기대하는 값의 길이로 종류를 가린다."""
    if len(expected) == 64:
        found = hashlib.sha256()
    else:
        found = hashlib.sha1(usedforsecurity=False)
        found.update(f"blob {path.stat().st_size}\0".encode())
    with path.open("rb") as file:
        while block := file.read(CHUNK):
            found.update(block)
    return found.hexdigest()


def fetch(url: str, path: Path, expected: str) -> None:
    if path.exists() and digest(path, expected) == expected:
        print(f"있음 {path}")
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    part = path.with_name(path.name + ".part")
    with urllib.request.urlopen(url, timeout=60) as answer, part.open("wb") as file:
        while block := answer.read(CHUNK):
            file.write(block)
    found = digest(part, expected)
    if found != expected:
        part.unlink()
        raise SystemExit(f"해시가 다르다: {path} {found}")
    part.replace(path)
    print(f"받음 {path}")


def main(root: Path) -> None:
    for folder, (repository, revision, files) in MODELS.items():
        for name, expected in files.items():
            fetch(f"https://huggingface.co/{repository}/resolve/{revision}/{name}", root / folder / name, expected)


if __name__ == "__main__":
    main(Path(sys.argv[1]))
