"""ALB가 WAF 앞에서 끊어 로그가 없는 위험 요청을 뺀 요청 세트를 만든다.

control-plane은 보낸 요청의 로그가 모두 있어야 재검증을 끝낸다. 그런 요청이 있으면 승인이 모두 멈추므로,
그 회차에서만 이 세트로 재검증한다. 저장소의 세트는 고치지 않는다. just aws-measure 뒤에 저장소 루트에서 실행:
  uv run --project services/agent python experiments/probe-aws-waf-request-set/reduced_set.py <저장소 밖의 폴더>
"""

import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RESULTS = Path(__file__).parent / "results"
GENERATED = ROOT / "waf" / "requests" / "generated"


def main() -> None:
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    out = Path(sys.argv[1]).resolve()
    if out.is_relative_to(ROOT):
        sys.exit("저장소 밖의 폴더를 준다.")
    rows = [json.loads(line) for line in (RESULTS / "requests.jsonl").read_text(encoding="utf-8").splitlines()]
    missing = {row["testId"]: row for row in rows if "logRecords" not in row}
    if not missing:
        sys.exit("로그가 없는 요청이 없다. 세트를 줄일 필요가 없다.")
    # 정상 요청이 빠지면 자동 롤백의 기준이 달라진다. 400이 아니면 로그가 늦거나 빠진 것이지 ALB가 끊은 것이 아니다.
    if other := [name for name, row in missing.items() if row["label"] != "attack" or row["status"] != 400]:
        sys.exit(f"ALB가 끊은 위험 요청이 아니다. 원인을 먼저 찾는다: {', '.join(other)}")

    out.mkdir(parents=True, exist_ok=True)
    manifest = json.loads((GENERATED / "manifest.json").read_text(encoding="utf-8"))
    for entry in manifest["sets"]:
        head, *tests = re.split(r"(?m)^(?=  - test_id: )", (GENERATED / entry["file"]).read_text(encoding="utf-8"))
        kept = [test for test in tests if not any(f'"{name}"' in test for name in missing)]
        content = (head + "".join(kept)).encode()
        (out / entry["file"]).write_bytes(content)
        entry["count"] = len(kept)
        entry["sha256"] = hashlib.sha256(content).hexdigest()
    manifest["total"] = sum(entry["count"] for entry in manifest["sets"])
    if manifest["total"] != len(rows) - len(missing):
        sys.exit("세트에서 뺄 요청을 찾지 못했다.")
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"{len(missing)}건을 뺐다: {', '.join(missing)}. 이 터미널에서 아래를 돌린 뒤 앱을 띄운다.")
    print(f"export DEFENSELOOP_RESPONSE_REQUESTSET=file:{(out / 'manifest.json').as_posix()}")


if __name__ == "__main__":
    main()
