import json
import re
from dataclasses import replace
from pathlib import Path

import pytest

from defenseloop_agent.crs_rules import chunks
from defenseloop_agent.knowledge import Chunk, load

ROOT = Path(__file__).parents[3]
KNOWLEDGE = ROOT / "services/agent/knowledge"

CRS = r"""# ------------------------------------------------------------------------
# OWASP CRS ver.4.31.0
# Copyright
# ------------------------------------------------------------------------

#
# -= Paranoia Level 1 (default) =- (apply only when tx.detection_paranoia_level is sufficiently high: 1 or higher)
#
SecRule TX:DETECTION_PARANOIA_LEVEL "@lt 1" "id:942011,phase:1,pass,nolog,skipAfter:END"

#
# Finds the first thing.
# Regular expression generated from regex-assembly/942140.ra.
# To update the regular expression run the following shell script
# (consult https://coreruleset.org/docs/development/regex_assembly/ for details):
#   crs-toolchain regex update 942140
#
SecRule REQUEST_COOKIES|!REQUEST_COOKIES:/__utm/|ARGS|REQUEST_HEADERS:User-Agent "@rx (?i)secret-pattern" \
    "id:942140,\
    phase:2,\
    msg:'SQL Injection Attack: Common DB Names Detected',\
    tag:'paranoia-level/1',\
    severity:'CRITICAL'"

SecRule ARGS "@rx other" "id:942150,phase:2,msg:'Second rule',tag:'paranoia-level/2'"
"""


@pytest.fixture(scope="module")
def loaded() -> list[Chunk]:
    return load(KNOWLEDGE)


def test_rule_description_keeps_the_comment_but_not_the_pattern() -> None:
    first, second = chunks("REQUEST-942-APPLICATION-ATTACK-SQLI.conf", CRS, "4.31.0")

    assert first["keys"] == ["rule:942140"]
    assert first["content"] == (
        "CRS 규칙 942140: SQL Injection Attack: Common DB Names Detected\n"
        "분류: SQL 주입. 내용 규칙(요청에 든 공격을 찾는다). 검사 수준(paranoia level) 1.\n"
        "보는 곳: 쿠키 값, 인자 값, User-Agent 헤더.\n"
        "규칙 파일의 설명(원문): Finds the first thing."
    )
    assert "v4.31.0" in str(first["sourceRef"])
    # 앞 규칙의 설명이 다음 규칙으로 넘어가지 않는다.
    assert "Finds" not in str(second["content"])


def test_family_nobody_classified_is_not_called_an_attack_rule() -> None:
    rule = CRS.replace("SecRule REQUEST_COOKIES|!REQUEST_COOKIES:/__utm/", "SecRule &TX:MAX|&REQUEST_HEADERS:Host")
    first, _ = chunks("REQUEST-920-PROTOCOL-ENFORCEMENT.conf", rule, "4.31.0")

    assert "내용 규칙인지 정책 규칙인지 아직 나누지 않았다." in str(first["content"])
    assert "보는 곳: Host 헤더의 개수, 인자 값, User-Agent 헤더." in str(first["content"])


def test_chained_conditions_are_all_listed() -> None:
    """첫 조건만 적으면 Range 헤더를 막는 920201이 경로를 문제 삼는 규칙으로 읽힌다."""
    rule = r"""SecRule REQUEST_BASENAME "@endsWith .pdf" \
    "id:920201,\
    msg:'Range: Too many fields for pdf request',\
    tag:'paranoia-level/2',\
    chain"
    SecRule REQUEST_HEADERS:Range|MATCHED_VARS "@rx x" \
        "chain"
        SecRule &ARGS:_method "@eq 1" \
            "setvar:'tx.score=+1'"
SecRule REQUEST_BODY "@rx y" "id:920202,msg:'Next'"
"""
    first, second = chunks("REQUEST-920-PROTOCOL-ENFORCEMENT.conf", rule, "4.31.0")

    assert "보는 곳: 경로의 마지막 조각, Range 헤더, 인자 값(_method)의 개수." in str(first["content"])
    assert "보는 곳: 본문." in str(second["content"])


@pytest.mark.parametrize(("action", "kept"), [("setvar:'TX.n=+1'", True), ("ctl:ruleRemoveById=921180", False)])
def test_comment_before_a_counting_rule_belongs_to_the_next_rule(action: str, kept: bool) -> None:
    rules = f"""# Counts names.
SecRule ARGS_NAMES "@rx ." "id:921170,phase:2,pass,nolog,{action}"
SecRule TX:/n/ "@gt 1" "id:921180,phase:2,msg:'HTTP Parameter Pollution'"
"""
    (only,) = chunks("REQUEST-921-PROTOCOL-ATTACK.conf", rules, "4.31.0")

    assert ("Counts names." in str(only["content"])) is kept


def test_shipped_rules_carry_the_kind_of_the_label_guide(loaded: list[Chunk]) -> None:
    """라벨 기준서 2-2절. 911100만 정책 규칙이고 920·921·922는 아직 나누지 않았다."""
    for chunk in loaded:
        if chunk.document == "crs-rules":
            family = chunk.name[:3]
            kind = (
                "정책 규칙(" if family == "911" else "아직 나누지" if family in {"920", "921", "922"} else "내용 규칙("
            )
            assert kind in chunk.content.splitlines()[1], chunk.name


def test_every_deployed_aws_rule_has_a_description(loaded: list[Chunk]) -> None:
    keys = {key for chunk in loaded for key in chunk.keys}
    aws = json.loads((ROOT / "infra/terraform/mini-stack/request-form-rules.json").read_text(encoding="utf-8"))
    environment = ROOT / "experiments/probe-aws-waf-request-set/results-v1/block/env.json"
    aws += json.loads(environment.read_text(encoding="utf-8"))["blockingRules"]

    assert {f"rule:{name}" for name in aws} == {k for k in keys if k.startswith("rule:") and not k[5:].isdigit()}


def test_rule_descriptions_are_for_the_deployed_version(loaded: list[Chunk]) -> None:
    rules = [chunk for chunk in loaded if chunk.document == "crs-rules"]
    image = re.search(r"coraza-crs:([\d.]+)-", (ROOT / "deploy/overlays/local/coraza.yaml").read_text(encoding="utf-8"))

    assert image
    assert {chunk.document_version for chunk in rules} == {f"crs-{image[1]}"}
    # 공격 탐지 규칙 206개, 911100, 아직 나누지 않은 920·921·922 계열 80개
    assert len(rules) == 287


def test_ids_are_ascii_and_change_with_the_content(loaded: list[Chunk]) -> None:
    ids = [chunk.evidence_id for chunk in loaded]

    assert len(set(ids)) == len(ids)
    assert all(re.fullmatch(r"ev-doc-[a-z-]+-[0-9a-f]{12}", id_) for id_ in ids)
    first = loaded[0]
    for changed in (replace(first, name="x"), replace(first, source_ref="x"), replace(first, content="x")):
        assert changed.evidence_id != first.evidence_id


def test_a_change_in_one_section_keeps_the_other_ids(tmp_path: Path, loaded: list[Chunk]) -> None:
    for file in KNOWLEDGE.iterdir():
        text = file.read_text(encoding="utf-8")
        if file.name == "response-guide.md":
            text = text.replace("임시 완화다.", "임시 완화일 뿐이다.")
        (tmp_path / file.name).write_text(text, encoding="utf-8")

    before = {chunk.evidence_id: chunk.name for chunk in loaded}
    after = {chunk.evidence_id: chunk.name for chunk in load(tmp_path)}

    assert [before[id_] for id_ in before.keys() - after.keys()] == ["WAF 대응의 한계"]
    assert [after[id_] for id_ in after.keys() - before.keys()] == ["WAF 대응의 한계"]


def test_route_and_rule_keys_are_well_formed(loaded: list[Chunk]) -> None:
    for chunk in loaded:
        for key in chunk.keys:
            assert re.fullmatch(r"rule:\w+|route:[A-Z]+ /\S+", key), key


def test_documents_do_not_quote_the_evaluation_set(loaded: list[Chunk]) -> None:
    """문서에 요청 세트의 값이 있으면 평가 정답을 미리 알려 주는 셈이다. 걸린 값은 화면에 찍지 않고 번호만 보여 준다."""
    requests = (ROOT / "waf/requests/eval-v1/requests.jsonl").read_text(encoding="utf-8").splitlines()
    values = {row["testId"]: str(row["value"]) for row in map(json.loads, requests) if len(str(row["value"])) >= 6}
    text = "\n".join(chunk.content for chunk in loaded if chunk.document != "crs-rules")

    assert values
    assert not [test_id for test_id, value in values.items() if value in text]
