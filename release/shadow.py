"""운영에서 모델이 분석한 사건을 후보 모델에게 다시 묻고, 답이 달라진 사건을 적는다.

답은 파일에만 남아 대응으로 이어지지 않는다.

저장소 루트에서 실행. <폴더>는 저장소 밖의 새 폴더다. 운영 로그가 들어가므로 커밋하지 않는다.
  uv run --project services/agent python release/shadow.py export <폴더> [--limit 100]
  uv run --project services/agent python release/ask.py ask <폴더> shadow <후보 모델>
  uv run --project services/agent python release/shadow.py report <폴더> <후보 모델>

export는 DATABASE_URL의 DB를 읽기 전용으로 열고, 문서를 찾으려고 임베딩 서버(EMBEDDING_URL)를 부른다.
model_call을 읽는 역할 계정은 없어(V15__database_roles.sql) DB 소유자의 주소를 넣는다.
"""

import argparse
import json
import os
import sys
from collections.abc import Iterator
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "eval"), str(ROOT / "release")]

from ask import ONCE, SHADOW, Row, results, valid  # noqa: E402
from defenseloop_agent import embeddings  # noqa: E402
from defenseloop_agent.analysis import add_knowledge  # noqa: E402
from defenseloop_agent.embeddings import Embedder  # noqa: E402
from defenseloop_agent.generated.analysis_request import AnalysisRequest, EvidenceItem  # noqa: E402
from defenseloop_agent.search import Connection, connect  # noqa: E402
from run import TEMPLATES, rows, write  # noqa: E402
from score import TARGET_KIND, table, utf8_output  # noqa: E402

REQUESTS = ROOT / "waf/requests/eval-v1/requests.jsonl"
COMPARED = {"incidentType": "유형", "riskLevel": "위험도", "templateId": "대응"}

# 사건마다 모델이 마지막으로 쓴 분석. 규칙으로 만든 분석은 비교할 답이 아니다.
ANSWERED = """
SELECT DISTINCT ON (r.incident_id) r.incident_id::text AS incident, i.source_asset_id AS asset, r.raw, r.received_at,
       c.model, c.prompt_version, c.knowledge_snapshot
FROM analysis_result r
JOIN incident i ON i.id = r.incident_id
JOIN asset a ON a.id = r.target_asset_id AND a.kind = %s
JOIN model_call c ON c.analysis_result_id = r.id
WHERE r.analyzer = 'MODEL'
ORDER BY r.incident_id, r.received_at DESC
"""
# control-plane이 에이전트에게 주는 것과 순서다(IncidentEvidence.collectedFor). 에이전트가 찾은 문서는 다시 찾는다.
COLLECTED = """
SELECT e.id, e.source, e.content
FROM incident_evidence g JOIN evidence e ON e.id = g.evidence_id
WHERE g.incident_id = %s::uuid AND e.source <> 'KNOWLEDGE'
ORDER BY e.id
"""


def held_out() -> tuple[str, ...]:
    """고정 테스트와 hold-out 요청의 시험 ID. 이 요청으로 생긴 사건을 여기서 물으면 시험을 미리 본 것이 된다."""
    return tuple(row["testId"] for row in rows(REQUESTS) if row["split"] in ONCE)


def exported(conn: Connection, embedder: Embedder, limit: int) -> Iterator[tuple[AnalysisRequest, Row]]:
    held = held_out()
    newest = sorted(conn.execute(ANSWERED, [TARGET_KIND]).fetchall(), key=lambda row: row["received_at"], reverse=True)
    for row in newest[:limit]:
        incident = row["incident"]
        sent = conn.execute("SELECT test_id FROM waf_event WHERE incident_id = %s::uuid", [incident]).fetchall()
        if any((event["test_id"] or "").endswith(held) for event in sent):
            continue
        given = [EvidenceItem.model_validate(item) for item in conn.execute(COLLECTED, [incident]).fetchall()]
        logs = AnalysisRequest(
            incidentId=incident, assets=[row["asset"]] if row["asset"] else [], templates=TEMPLATES, evidence=given
        )
        asked, found = add_knowledge(conn, embedder, logs)
        said = {"model": row["model"], "promptVersion": row["prompt_version"], "knowledge": row["knowledge_snapshot"]}
        yield asked, {"incidentId": incident, "knowledgeNow": found.snapshot, "output": row["raw"]} | said


def export(conn: Connection, embedder: Embedder, folder: Path, limit: int) -> None:
    if any((parent / ".git").exists() for parent in folder.resolve().parents):
        raise SystemExit("운영 로그가 들어가므로 저장소 밖의 폴더를 준다.")
    if folder.exists():
        raise SystemExit(f"이미 있는 폴더다: {folder}")
    conn.execute("SET default_transaction_read_only = on")
    found = list(exported(conn, embedder, limit))
    if not found:
        raise SystemExit("다시 물을 사건이 없다.")
    write(folder / "inputs/shadow.jsonl", (asked.model_dump_json() for asked, _ in found))
    write(folder / "inputs/snapshot.txt", [found[0][1]["knowledgeNow"]])
    write(folder / "operational.jsonl", (json.dumps(said, ensure_ascii=False) for _, said in found))
    print(f"{len(found)}건을 내보냈다.")


def report(folder: Path, model: str) -> str:
    out = results(folder, SHADOW, model)
    environment = json.loads((out / "env.json").read_text(encoding="utf-8"))
    if "calls" not in environment:
        raise SystemExit(f"{out.name}을 끝까지 묻지 않았다.")
    operational = {row["incidentId"]: row for row in rows(folder / "operational.jsonl")}
    changed, broken, elsewhere = [], 0, 0
    answers = list(rows(out / "results.jsonl"))
    for row in answers:
        before = operational[row["incidentId"]]
        old, new = before["output"], row["output"] or ""
        conditions = (before["promptVersion"], before["knowledge"])
        elsewhere += conditions != (environment["promptVersion"], environment["knowledge"])
        broken += not valid(new)
        if valid(old) and valid(new):
            told = [json.loads(text) for text in (old, new)]
            differ = [
                f"{label} {told[0][n]} → {told[1][n]}" for n, label in COMPARED.items() if told[0][n] != told[1][n]
            ]
        else:
            shape = ["계약에 맞음" if valid(text) else "계약에 맞지 않음" for text in (old, new)]
            differ = [" → ".join(shape)] if shape[0] != shape[1] else []
        if differ:
            changed.append((row["incidentId"], before["model"], ", ".join(differ)))
    lines = [
        f"# shadow: {model}\n",
        f"- 다시 물은 사건 {len(answers)}건, 답이 달라진 사건 {len(changed)}건",
        f"- 후보의 답이 계약에 맞지 않거나 없음 {broken}건",
        f"- 운영 때와 지시문이나 문서의 버전이 다른 사건 {elsewhere}건. 모델 때문에 달라졌다고 할 수 없다",
        "- 정답이 없으므로 어느 쪽이 맞는지는 사람이 본다. 채택 조건으로 쓰지 않는다",
        *(table(["사건", "운영 모델", "달라진 것(운영 → 후보)"], changed) if changed else []),
    ]
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description="운영 사건을 후보 모델에게 다시 묻는다")
    commands = parser.add_subparsers(dest="command", required=True)
    exporting = commands.add_parser("export", help="분석이 끝난 사건을 파일로 내보낸다")
    exporting.add_argument("folder", type=Path)
    exporting.add_argument("--limit", type=int, default=100, help="최근 사건부터 이만큼")
    reporting = commands.add_parser("report", help="운영의 답과 후보의 답을 비교한다")
    reporting.add_argument("folder", type=Path)
    reporting.add_argument("model")
    args = parser.parse_args()
    utf8_output()
    if args.command == "export":
        with connect(os.environ["DATABASE_URL"]) as conn:
            export(conn, embeddings.configured(), args.folder, args.limit)
    else:
        text = report(args.folder, args.model)
        write(args.folder / f"report-{args.model.replace('/', '--')}.md", [text.rstrip()])
        print(text)


if __name__ == "__main__":
    main()
