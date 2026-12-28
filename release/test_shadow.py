"""운영 사건을 내보내고, 후보에게 다시 묻고, 답이 달라진 것을 적는다. Docker로 PostgreSQL을 띄운다."""

import json
from pathlib import Path

import ask
import pytest
import shadow
from defenseloop_agent.search import Connection, connect, index
from fake_vllm import FakeVllm, running
from postgres import migrated_database
from psycopg.errors import ReadOnlySqlTransaction
from run import rows
from test_search import CHUNKS, WordEmbedder

CANDIDATE = "a5-s1-v3-bbbbbbbbbbbb"
LOG = {
    "method": "POST",
    "path": "/rest/user/login",
    "query": None,
    "action": "ALLOW",
    "stoppedBy": None,
    "matchedRules": ["942100"],
    "matchedData": [],
}


def incident(conn: Connection, number: int, *, test: str | None = None, target: str = "waf") -> str:
    """로그 하나로 생기고 모델이 분석을 마친 사건"""

    def one(sql: str, *values: object) -> str:
        row = conn.execute(sql, values).fetchone()
        assert row
        return str(row["id"])

    name = one("INSERT INTO incident (dedup_key, title, source_asset_id) VALUES (%s, '', 'app') RETURNING id", number)
    log = f"ev-waf-{number}"
    one(
        "INSERT INTO waf_event (source, source_event_id, occurred_at, action, test_id, grouped_at, incident_id)"
        " VALUES ('CORAZA_AUDIT_JSON', %s, now(), 'ALLOW', %s, now(), %s) RETURNING id",
        number,
        test,
        name,
    )
    one(
        "INSERT INTO evidence (id, source, source_ref, content, content_sha256, collected_at)"
        " VALUES (%s, 'WAF_LOG', '', %s, repeat('0', 64), now()) RETURNING id",
        log,
        json.dumps(LOG),
    )
    said = {
        "incidentId": name,
        "incidentType": "WAF_MISS",
        "riskLevel": "CRITICAL",
        "findings": [{"field": "wafDecision", "value": "matched", "evidenceIds": [log]}],
        "templateId": "waf-rule-block-v1",
        "impactScope": ["app"],
    }
    result = one(
        "INSERT INTO analysis_result (incident_id, raw, target_asset_id) VALUES (%s, %s, %s) RETURNING id",
        name,
        json.dumps(said),
        target,
    )
    job = one("INSERT INTO job (kind, incident_id) VALUES ('ANALYZE', %s) RETURNING id", name)
    conn.execute("INSERT INTO incident_evidence (incident_id, evidence_id) VALUES (%s, %s)", [name, log])
    conn.execute(
        "INSERT INTO model_call (job_id, attempt, incident_id, outcome, analysis_result_id, model, prompt_version,"
        " knowledge_snapshot, prompt_tokens, completion_tokens, seconds)"
        " VALUES (%s, 1, %s, 'ANSWERED', %s, 'base', 'prompt-old', 'knowledge-old', 1, 1, 1)",
        [job, name, result],
    )
    return name


def test_asks_operational_incidents_again_read_only(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    folder = tmp_path / "shadow"
    with migrated_database() as url, connect(url) as conn:
        for name, kind in (("app", "WEB_APP"), ("waf", "WAF_WEB_ACL"), ("space", "K8S_NAMESPACE")):
            conn.execute("INSERT INTO asset (id, kind, name, environment) VALUES (%s, %s, '', 'LOCAL')", [name, kind])
        index(conn, WordEmbedder(), CHUNKS)
        wanted = incident(conn, 1, test="demo-1")
        held = incident(conn, 2, test=f"run-{shadow.held_out()[0]}")
        network = incident(conn, 3, target="space")

        shadow.export(conn, WordEmbedder(), folder, 100)

        with pytest.raises(ReadOnlySqlTransaction):
            conn.execute("DELETE FROM job")
        with pytest.raises(SystemExit, match="이미 있는 폴더"):
            shadow.export(conn, WordEmbedder(), folder, 100)
        (tmp_path / "other/.git").mkdir(parents=True)
        for inside in (shadow.ROOT / "release/leak", tmp_path / "other/sub/leak"):
            with pytest.raises(SystemExit, match="저장소 밖"):
                shadow.export(conn, WordEmbedder(), inside, 100)

    (asked,) = rows(folder / "inputs/shadow.jsonl")
    assert asked["incidentId"] == wanted
    assert {held, network}.isdisjoint(row["incidentId"] for row in rows(folder / "operational.jsonl"))
    assert [item["source"] for item in asked["evidence"]][-1] == "WAF_LOG" and len(asked["evidence"]) > 1

    with running(FakeVllm(["base", CANDIDATE])) as fake:
        monkeypatch.setenv("MODEL_URL", fake.url)
        ask.ask(folder, "shadow", CANDIDATE, None, True)
    text = shadow.report(folder, CANDIDATE)

    assert "다시 물은 사건 1건, 답이 달라진 사건 1건" in text
    assert "문서의 버전이 다른 사건 1건" in text
    assert wanted in text and "→" in text
