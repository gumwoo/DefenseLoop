"""DB와의 통신이 소리 없이 끊겼을 때 다른 실행기가 이어받는지, 끊긴 실행기가 돌아오는지 잰다(TS-007).

RoleFlowTest를 DB 시간 제한만 바꿔 돌리고, 테스트가 로그에 남긴 시각을 결과 파일로 모은다.
테스트는 일마다 60초를 기다린다. 그 안에 일어나지 않은 일은 결과에 없고, 테스트의 실패로 남는다.

Docker와 JDK가 있으면 된다. 저장소 루트에서 실행:
  python experiments/probe-db-connection-cut/run.py <설정> <끊어 둘 초> <결과 파일>
설정: none(둘 다 없음), idle(idle_in_transaction_session_timeout만), socket(socketTimeout만), both(앱의 기본값 그대로)
"""

import json
import os
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PROJECT = ROOT / "services/control-plane"
TEST = "io.github.gumwoo.defenseloop.RoleFlowTest"
METHOD = "theOtherExecutorTakesOverWhenOneIsCutOffFromTheDatabase"
PROPERTIES = "spring.datasource.hikari.data-source-properties."
NO_SOCKET = {PROPERTIES + "socketTimeout": "0"}
NO_IDLE = {PROPERTIES + "options": "-c idle_in_transaction_session_timeout=0"}
SETTINGS = {"none": NO_SOCKET | NO_IDLE, "idle": NO_SOCKET, "socket": NO_IDLE, "both": {}}
MARK = re.compile(r"DB cut (\w+) (\d+) ms: (.+)")


def git(*args: str) -> str:
    return subprocess.run(["git", *args], cwd=ROOT, check=True, capture_output=True, encoding="utf-8").stdout.strip()


def main() -> None:
    setting, seconds, output = sys.argv[1], int(sys.argv[2]), Path(sys.argv[3]).resolve()
    environment = os.environ | {
        "DEFENSELOOP_DB_CUT_SECONDS": str(seconds),
        "SPRING_APPLICATION_JSON": json.dumps(SETTINGS[setting]),
    }
    gradlew = PROJECT / ("gradlew.bat" if os.name == "nt" else "gradlew")
    started = datetime.now(UTC)
    report = PROJECT / f"build/test-results/test/TEST-{TEST}.xml"
    report.unlink(missing_ok=True)
    subprocess.run(
        [str(gradlew), "test", "--rerun", "--tests", f"{TEST}.{METHOD}"], cwd=PROJECT, env=environment, check=False
    )
    suite = ET.parse(report).getroot()
    moments: dict[str, dict[str, object]] = {}
    for moment, elapsed, what in MARK.findall(suite.findtext("system-out") or ""):
        moments.setdefault(moment, {"marksMs": {}})["marksMs"][what.strip()] = int(elapsed)  # type: ignore[index]
    for case in suite.findall("testcase"):
        moment = next(name for name in ("SAVING", "COMMITTED", "WRITTEN") if name in case.get("name", ""))
        failure = case.find("failure")
        moments.setdefault(moment, {"marksMs": {}})["failure"] = (
            None if failure is None else (failure.get("message") or "").splitlines()[0]
        )
    result = {
        "startedAt": started.isoformat(timespec="seconds"),
        "commit": git("rev-parse", "HEAD"),
        "uncommittedChanges": bool(git("status", "--porcelain", "--", "services/control-plane")),
        "setting": setting,
        "cutSeconds": seconds,
        "moments": moments,
    }
    output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
