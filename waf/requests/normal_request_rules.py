"""정상 요청에 걸린 규칙 목록(policies/*-normal-request-rules.json)을 측정 기록에서 만든다.

control-plane은 이 목록의 규칙을 차단으로 바꾸지 않는다(docs/design/rule-planning.md).
위험 요청마다 걸린 규칙도 함께 넣는다. 관측으로 내리면 통과하게 될 공격을 세는 데 쓴다.
모든 규칙이 관측인 WAF에 요청 세트를 보내 잰 기록만 쓴다.
요청 세트나 WAF(이미지, 관리형 규칙 그룹의 버전)가 잰 뒤에 바뀌었으면 만들지 않는다.

저장소 루트에서 실행:
  uv run --project services/agent python waf/requests/normal_request_rules.py [--check]
"""

import json
import re
import sys
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
MANIFEST = "waf/requests/generated/manifest.json"
DEPLOYMENT = "deploy/overlays/local/coraza.yaml"
MINI_STACK = "infra/terraform/mini-stack/variables.tf"

# Coraza로 잰 요청 세트의 파일 해시(manifest.json). 다시 재면 그때의 값으로 바꾼다. AWS의 기록에는 해시가 들어 있다.
CORAZA_SETS = {
    "benign-flow": "567f6b5b3b195d755661b000607351adb5e9c31f8aa3290e36bb85453e14a1e6",
    "hard-negative": "6fea500cd2ed9027914d6c22724ba71425b8ea0962bf523a5f56f51db49075de",
    "attack": "4aa21a0e4924ad4683087e1e3732cdef956600b1be31cca8315b04531bd53202",
}


def load(path: str) -> Any:
    return json.loads((ROOT / path).read_text(encoding="utf-8"))


def coraza(env: Any) -> str:
    image = str(env["images"]["coraza"])
    if f"image: {image}\n" not in (ROOT / DEPLOYMENT).read_text(encoding="utf-8"):
        raise SystemExit(f"잰 WAF 이미지가 {DEPLOYMENT}와 다르다. 다시 잰다.")
    return image


def aws_managed(env: Any) -> str:
    text = (ROOT / MINI_STACK).read_text(encoding="utf-8")
    groups = dict(re.findall(r'\{ name = "(\w+)", version = "([\w.]+)" \}', text))
    if not groups or env["managedRuleGroups"] != groups:
        raise SystemExit(f"잰 관리형 규칙 그룹이 {MINI_STACK}와 다르다. 다시 잰다.")
    return ", ".join(f"{name} {version}" for name, version in groups.items())


@dataclass(frozen=True)
class Measurement:
    results: str
    out: str
    # env.json을 받아 무엇을 쟀는지 돌려준다. 지금 쓰는 WAF와 다르면 멈춘다.
    waf: Callable[[Any], str]


MEASUREMENTS = [
    Measurement(
        "experiments/probe-coraza-policy-reload/results", "policies/coraza-crs-normal-request-rules.json", coraza
    ),
    Measurement(
        "experiments/probe-aws-waf-request-set/results", "policies/aws-managed-normal-request-rules.json", aws_managed
    ),
]


def build(measurement: Measurement) -> str:
    manifest = load(MANIFEST)
    env = load(f"{measurement.results}/env.json")
    current_sets = {s["name"]: s["sha256"] for s in manifest["sets"]}
    measured_sets = env.get("requestSetSha256", CORAZA_SETS)
    if current_sets != {name: measured_sets.get(name) for name in current_sets}:
        raise SystemExit("요청 세트가 잰 뒤에 바뀌었다. WAF를 모두 관측으로 두고 다시 잰다.")
    waf = measurement.waf(env)

    lines = (ROOT / measurement.results / "requests.jsonl").read_text(encoding="utf-8").splitlines()
    observed = [r for r in map(json.loads, lines) if r["run"] == "observe"]
    if any(r.get("blocked") for r in observed):
        raise SystemExit("막힌 요청이 있다. 막힌 요청의 기록에는 걸린 규칙이 다 남지 않는다.")
    benign, benign_count = of_label(manifest, observed, "benign")
    attacks, _ = of_label(manifest, observed, "attack")
    if any("rules" not in r for r in benign):
        raise SystemExit("WAF 로그가 없는 정상 요청이 있다. 다시 잰다.")
    # 400을 받고 로그가 없는 것은 ALB가 WAF 앞에서 끊은 요청이다. 규칙을 바꿔도 통과하지 않는다.
    if any("rules" not in r and r["status"] != 400 for r in attacks):
        raise SystemExit("WAF 로그가 없는 위험 요청이 있다. 다시 잰다.")

    hits = Counter(rule for r in benign for rule in set(r["rules"]))
    result = {
        "note": "waf/requests/normal_request_rules.py가 만든다. 손으로 고치지 않는다.",
        "source": f"{measurement.results}/requests.jsonl",
        "waf": waf,
        "requestSet": {"version": manifest["version"], "requests": benign_count, "sha256": current_sets},
        "rules": dict(sorted(hits.items())),
        "attacks": {r["testId"]: sorted(set(r["rules"])) for r in attacks if "rules" in r},
        "attacksWithoutLog": [r["testId"] for r in attacks if "rules" not in r],
    }
    text = json.dumps(result, ensure_ascii=False, indent=2) + "\n"
    # 규칙 목록을 한 줄에 쓴다. 포매터(prettier)가 만드는 모양과 같다.
    return re.sub(r"\[\n\s+([^\]]+?)\n\s+\]", lambda m: "[" + re.sub(r"\n\s+", " ", m[1]) + "]", text)


def of_label(manifest: Any, observed: list[Any], label: str) -> tuple[list[Any], int]:
    """그 라벨의 기록과 세트의 요청 수. 요청마다 기록이 하나씩 있어야 한다."""
    records = sorted((r for r in observed if r["label"] == label), key=lambda r: str(r["testId"]))
    expected = sum(s["count"] for s in manifest["sets"] if s["label"] == label)
    if len({r["testId"] for r in records}) != expected or len(records) != expected:
        raise SystemExit(f"{label} 요청 {expected}건 가운데 {len(records)}건의 기록만 있다.")
    return records, expected


def main() -> None:
    check = "--check" in sys.argv[1:]
    for measurement in MEASUREMENTS:
        out = ROOT / measurement.out
        # 아직 재지 않은 WAF는 기록이 없다.
        if not (ROOT / measurement.results / "requests.jsonl").exists():
            if out.exists():
                raise SystemExit(f"{measurement.out}의 측정 기록이 없다.")
            print(f"측정 기록이 없어 {measurement.out}을 건너뛴다.")
            continue
        text = build(measurement)
        if not check:
            out.write_text(text, encoding="utf-8", newline="\n")
        elif not out.exists() or out.read_text(encoding="utf-8") != text:
            raise SystemExit(f"{measurement.out}이 측정 기록과 다르다. just normal-request-rules 결과를 커밋한다.")


if __name__ == "__main__":
    main()
