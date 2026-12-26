"""앱과 DB 사이의 패킷을 커널에서 버려, 이어받는지와 끊긴 앱이 돌아오는지 잰다(TS-007).

run.py의 중계기는 DB의 답을 대신 받고 버린다. 여기서는 앱 컨테이너의 iptables가 버리므로 TCP가 답을 다시 보낸다.
앱은 배포할 때와 같은 이미지다. control-plane 역할 둘이 분석 작업을 나눠 하고, 에이전트는 이 스크립트가 대신한다.

때(moment):
  saving   사건과 작업을 잠근 채 결과를 저장하는 중에 끊는다
  heartbeat saving과 같지만, lease를 늘리려는 다른 연결이 그 작업의 잠금을 기다리고 있을 때 끊는다
  claiming 작업을 가져가는 커밋의 답을 받지 못하게 끊는다
  poweroff saving과 같은 때 끊고 앱을 죽인다. 연결을 닫는 패킷도 나가지 않아 전원이 나간 노드와 같다

Docker가 떠 있어야 하고, 이미지를 먼저 만든다. 저장소 루트에서 실행:
  docker build -f services/control-plane/Dockerfile -t defenseloop-probe/control-plane:local .
  uv run --project services/agent python experiments/probe-db-connection-cut/packets.py <때> <설정> <끊어 둘 초> <결과>
설정은 run.py와 같다: none, idle, socket, both
"""

import json
import re
import subprocess
import sys
import threading
import time
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import LiteralString

import psycopg
from run import SETTINGS, git

IMAGE = "defenseloop-probe/control-plane:local"
POSTGRES = "pgvector/pgvector:pg17"
IPTABLES = "kindest/node:v1.35.8"  # iptables가 들어 있고 kind 때문에 이미 받아 둔 이미지
NETWORK = DATABASE = "probe-cut-db"
APPS = ("probe-cut-app-1", "probe-cut-app-2")
PASSWORD = uuid.uuid4().hex
AFTER_RESTORE_SECONDS = 150  # 끊은 동안 벌어진 TCP 재전송 간격(최대 120초)보다 길게 본다
RULES = ("INPUT -p tcp --sport 5432", "OUTPUT -p tcp --dport 5432")
HOLD: dict[str, LiteralString] = {
    "saving": "AFTER INSERT ON model_call DEFERRABLE INITIALLY IMMEDIATE FOR EACH ROW",
    "claiming": "AFTER UPDATE ON job DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.attempt > OLD.attempt)",
}


class Agent(BaseHTTPRequestHandler):
    """분석을 거절하는 에이전트. 앱은 규칙으로 분석해 저장한다."""

    def do_POST(self) -> None:
        self.rfile.read(int(self.headers["Content-Length"]))
        body = b'{"reason": "MODEL_REFUSED"}'
        self.send_response(422)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        pass


def docker(*args: str, check: bool = True) -> str:
    done = subprocess.run(["docker", *args], capture_output=True, encoding="utf-8", check=False)
    if check and done.returncode != 0:
        raise RuntimeError(f"docker {args[0]}: {done.stderr.strip()}")
    return done.stdout + done.stderr if args[0] == "logs" else done.stdout.strip()


def iptables(app: str, script: str) -> str:
    return docker(
        *("run", "--rm", "--network", f"container:{app}", "--cap-add", "NET_ADMIN"),
        *("--entrypoint", "sh", IPTABLES, "-c", script),
    )


def until(what: str, condition: Callable[[], bool], seconds: float = 180) -> None:
    deadline = time.monotonic() + seconds
    while not condition():
        if time.monotonic() > deadline:
            raise TimeoutError(what)
        time.sleep(0.2)


def clean_up() -> None:
    docker("rm", "-f", *APPS, DATABASE, check=False)
    docker("network", "rm", NETWORK, check=False)


def start_database() -> psycopg.Connection:
    docker("network", "create", NETWORK)
    docker(
        *("run", "-d", "--name", DATABASE, "--network", NETWORK, "-p", "127.0.0.1::5432"),
        *("-e", f"POSTGRES_PASSWORD={PASSWORD}", "-e", "POSTGRES_USER=defenseloop", POSTGRES),
    )
    # 처음 뜰 때 한 번 다시 시작하므로 TCP로 받을 때까지 기다린다.
    until("database", lambda: "accepting" in docker("exec", DATABASE, "pg_isready", "-h", "127.0.0.1", check=False))
    docker(
        *("run", "--rm", "--network", NETWORK, *environment("defenseloop"), "--entrypoint", "java", IMAGE),
        *("-cp", "control-plane.jar", "io.github.gumwoo.defenseloop.MigrateDatabase"),
    )
    port = docker("port", DATABASE, "5432/tcp").splitlines()[0].rsplit(":", 1)[1]
    return psycopg.connect(
        host="127.0.0.1", port=port, user="defenseloop", password=PASSWORD, dbname="defenseloop", autocommit=True
    )


def environment(account: str) -> list[str]:
    values = {
        "DB_URL": f"jdbc:postgresql://{DATABASE}:5432/defenseloop",
        "DB_USERNAME": account,
        "DB_PASSWORD": PASSWORD,
    }
    return [part for name, value in values.items() for part in ("-e", f"{name}={value}")]


def start_app(name: str, setting: str, agent_port: int) -> None:
    docker(
        *("run", "-d", "--name", name, "--network", NETWORK, "--memory", "512m"),
        *environment("defenseloop_control_plane"),
        *(
            "-e",
            "SPRING_PROFILES_ACTIVE=control-plane",
            "-e",
            f"SPRING_APPLICATION_JSON={json.dumps(SETTINGS[setting])}",
        ),
        *("-e", f"DEFENSELOOP_ANALYSIS_AGENT_URL=http://host.docker.internal:{agent_port}", IMAGE),
    )


def one(db: psycopg.Connection, sql: LiteralString, *params: object) -> object:
    row = db.execute(sql, params).fetchone()
    return None if row is None else row[0]


def add_incident(db: psycopg.Connection) -> object:
    """분석을 기다리는 사건. 근거는 규칙이 차단을 제안할 만한 WAF 로그 한 줄이다."""
    log = '{"method": "GET", "path": "/", "action": "ALLOW", "stoppedBy": null, "matchedRules": ["942100"]}'
    with db.transaction():
        db.execute(
            "INSERT INTO asset (id, kind, name, environment) VALUES ('probe-app', 'WEB_APP', 'app', 'LOCAL'),"
            " ('probe-waf', 'WAF_WEB_ACL', 'waf', 'LOCAL') ON CONFLICT DO NOTHING"
        )
        incident = one(
            db,
            "INSERT INTO incident (dedup_key, title, source_asset_id, target_asset_id, state)"
            " VALUES (gen_random_uuid()::text, 'probe', 'probe-app', 'probe-waf', 'TRIAGED') RETURNING id",
        )
        db.execute(
            "INSERT INTO evidence (id, source, source_ref, content, content_sha256, collected_at)"
            " VALUES (%s, 'WAF_LOG', 'probe', %s, repeat('0', 64), now())",
            (f"ev-{incident}", log),
        )
        db.execute(
            "INSERT INTO incident_evidence (incident_id, evidence_id) VALUES (%s, %s)", (incident, f"ev-{incident}")
        )
    return incident


def measure(db: psycopg.Connection, moment: str, seconds: int) -> dict[str, object]:
    db.execute(
        "CREATE FUNCTION wait_for_probe() RETURNS trigger LANGUAGE plpgsql AS"
        " $$ BEGIN PERFORM pg_advisory_xact_lock_shared(1); RETURN NULL; END $$"
    )
    trigger: LiteralString = "CREATE CONSTRAINT TRIGGER wait_for_probe "
    db.execute(trigger + HOLD["claiming" if moment == "claiming" else "saving"] + " EXECUTE FUNCTION wait_for_probe()")
    db.execute("SELECT pg_advisory_lock(1)")
    first = add_incident(db)
    waiting: LiteralString = "SELECT pid FROM pg_locks WHERE locktype = 'advisory' AND objid = 1 AND NOT granted"
    until("a waiting session", lambda: one(db, waiting) is not None, 60)
    session = one(db, waiting)
    address = one(db, "SELECT host(client_addr) FROM pg_stat_activity WHERE pid = %s", session)
    addresses = {
        name: docker("inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", name) for name in APPS
    }
    cut_off = next(name for name, found in addresses.items() if found == address)
    other = next(name for name in APPS if name != cut_off)

    if moment == "heartbeat":
        # 다른 앱도 같은 사건을 등록하려다 기다릴 수 있다. 끊을 앱의 것만 센다.
        blocked: LiteralString = (
            "SELECT 1 FROM pg_stat_activity WHERE %s = ANY(pg_blocking_pids(pid))"
            " AND host(client_addr) = %s AND query LIKE 'UPDATE job%%lease_expires_at = clock_timestamp()%%'"
        )
        until("a heartbeat waiting for the job", lambda: one(db, blocked, session, address) is not None, 30)

    iptables(cut_off, "; ".join(f"iptables -I {rule} -j DROP" for rule in RULES))
    cut_at = time.monotonic()
    db.execute("SELECT pg_advisory_unlock(1)")  # DB는 하던 문장이나 커밋을 끝내지만 앱은 그 답을 받지 못한다.
    if moment == "poweroff":
        docker("kill", cut_off)

    marks: dict[str, int] = {}
    pending: dict[str, Callable[[], bool]] = {
        "session closed": lambda: one(db, "SELECT 1 FROM pg_stat_activity WHERE pid = %s", session) is None,
        "second attempt": lambda: one(db, "SELECT max(attempt) FROM job WHERE incident_id = %s", first) == 2,
        "first incident analyzed": lambda: one(db, "SELECT state FROM incident WHERE id = %s", first) == "PROPOSED",
    }

    def watch(until_ms: float) -> None:
        while pending and (time.monotonic() - cut_at) * 1000 < until_ms:
            for what in [what for what, happened in pending.items() if happened()]:
                marks[what] = round((time.monotonic() - cut_at) * 1000)
                del pending[what]
            time.sleep(0.05)

    watch(10_000)
    behind = db.execute(
        "SELECT host(client_addr), left(regexp_replace(query, '\\s+', ' ', 'g'), 60) FROM pg_stat_activity"
        " WHERE %s = ANY(pg_blocking_pids(pid))",
        (session,),
    ).fetchall()
    result: dict[str, object] = {
        "marksMs": marks,
        "waitingForCutOffSessionAfter10s": [
            {"from": "cut-off app" if found == address else "other app", "query": query} for found, query in behind
        ],
    }
    watch(seconds * 1000)
    if moment != "poweroff":
        time.sleep(max(0.0, seconds - (time.monotonic() - cut_at)))
        docker("kill", other)
        result["droppedPackets"] = [
            int(count) for count in iptables(cut_off, "iptables -nvxL | awk '/DROP/ && /5432/ {print $1}'").split()
        ]
        iptables(cut_off, "; ".join(f"iptables -D {rule} -j DROP" for rule in RULES))
        marks["restored"] = round((time.monotonic() - cut_at) * 1000)
        second = add_incident(db)
        pending["cut-off app analyzed the next incident"] = lambda: (
            one(db, "SELECT state FROM incident WHERE id = %s", second) == "PROPOSED"
        )
        watch(marks["restored"] + AFTER_RESTORE_SECONDS * 1000)
    result["watchedMs"] = round((time.monotonic() - cut_at) * 1000)
    result["attempts"] = one(db, "SELECT max(attempt) FROM job WHERE incident_id = %s", first)
    result["analysisResults"] = one(db, "SELECT count(*) FROM analysis_result WHERE incident_id = %s", first)
    result["databaseLog"] = re.findall(r"(?:FATAL|LOG): .*(?:timeout|reset|lost).*", docker("logs", DATABASE))
    result["brokenConnectionsInCutOffApp"] = len(re.findall("marked as broken", docker("logs", cut_off)))
    return result


def main() -> None:
    moment, setting, seconds, output = sys.argv[1], sys.argv[2], int(sys.argv[3]), Path(sys.argv[4])
    started = datetime.now(UTC)
    server = ThreadingHTTPServer(("127.0.0.1", 0), Agent)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    clean_up()
    try:
        with start_database() as db:
            db.execute(f"ALTER ROLE defenseloop_control_plane LOGIN PASSWORD '{PASSWORD}'".encode())
            for name in APPS:
                start_app(name, setting, server.server_port)
            for name in APPS:
                until(name, lambda name=name: "Started ControlPlaneApplication" in docker("logs", name))  # type: ignore[misc]
            measured = measure(db, moment, seconds)
    except TimeoutError:
        for name in APPS:
            print(docker("logs", "--tail", "40", name, check=False), file=sys.stderr)
        raise
    finally:
        clean_up()
    result = {
        "startedAt": started.isoformat(timespec="seconds"),
        "commit": git("rev-parse", "HEAD"),
        "uncommittedChanges": bool(git("status", "--porcelain", "--", "services/control-plane")),
        "moment": moment,
        "setting": setting,
        "cutSeconds": seconds,
        **measured,
    }
    output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
