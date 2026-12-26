"""시험용 kind(defenseloop-failover)에서 정책을 적용하는 중에 실행기를 죽이고, 다른 실행기가 이어받는지 기록한다.

설명은 README.md에 있다. 저장소 루트에서 아래 순서로 실행한다. KUBECONFIG는 up.sh가 만든 파일을 가리켜야 한다.

  failover.py rehearse <폴더>             사건 없이 잠금과 장애가 하나씩 되는지 본다
  failover.py incidents <폴더> [장애...]  모델이 꺼진 채 장애마다 쓸 사건을 만든다
  failover.py faults <폴더> [장애...]     사건을 하나씩 승인받으며 장애를 일으킨다
  failover.py relocate <폴더>             노드를 죽이고 Pod가 언제 옮겨지는지 본다
  failover.py report <폴더>               중복, 유실, 이어받은 시간을 센다

장애의 이름은 pod-killed, node-killed, node-cut, late-write다. 적지 않으면 넷 모두다.
"""

import json
import os
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, NamedTuple

CLUSTER = "defenseloop-failover"
CONTROL_PLANE = f"{CLUSTER}-control-plane"
WORKERS = (f"{CLUSTER}-worker", f"{CLUSTER}-worker2")
AUDIT_LOG = "/var/log/kubernetes/kube-apiserver-audit.log"
LEASE = 30  # defenseloop.response.lease의 기본값(초)
STUCK_AFTER = 120  # lease의 네 배를 기다려도 이어받지 못하면 막힌 것으로 본다
DONE = ("RESOLVED", "ROLLED_BACK", "MANUAL_REQUIRED")
BACK = "끊겼던 실행기가 다시 작업을 물음"
RESPONDING = ("APPROVED", "APPLYING", "VERIFYING", "ROLLING_BACK")

SQL_INJECTION = "' UNION SELECT 1,2,3 FROM users--"
SCRIPT = "<script>alert(document.cookie)</script>"
# 노드 밖으로 오가는 것만 버린다. 노드 안까지 막으면 kubelet이 앱의 상태를 확인하지 못해 컨테이너를 다시 띄운다.
CUT = "iptables {0} INPUT -i eth0 -j DROP; iptables {0} OUTPUT -o eth0 -j DROP; " + (
    "iptables {0} FORWARD -i eth0 -j DROP; iptables {0} FORWARD -o eth0 -j DROP"
)
# 그 주소에서 API 서버로 가는 것만 control-plane 노드에서 버린다.
API_CUT = "for ip in {1}; do iptables {0} INPUT -p tcp -s $ip --dport 6443 -j DROP; done"
API_DROPPED = "iptables -nvxL INPUT | awk '/dpt:6443/ {n += $1} END {print n + 0}'"


def run(*command: str, stdin: str | None = None, check: bool = True, timeout: int = 120) -> str:
    done = subprocess.run(
        command, input=None if stdin is None else stdin.encode(), capture_output=True, timeout=timeout, check=False
    )
    if check and done.returncode != 0:
        raise RuntimeError(f"{' '.join(command)}: {done.stderr.decode(errors='replace').strip()}")
    return done.stdout.decode(errors="replace").replace("\r\n", "\n")


def kubectl(*args: str, **options: Any) -> str:
    return run("kubectl", "--context", f"kind-{CLUSTER}", *args, **options)


def node_shell(node: str, script: str, **options: Any) -> str:
    return run("docker", "exec", node, "sh", "-c", script, **options)


class Database:
    """postgres-0 안의 psql 하나. 연결을 열어 두므로 잠금을 쥐거나 자주 물을 수 있다."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        psql = "psql -X -q -At -v ON_ERROR_STOP=1 -U defenseloop -d defenseloop"
        self.psql = subprocess.Popen(
            f"kubectl --context kind-{CLUSTER} -n defenseloop exec -i postgres-0 -- {psql}".split(),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

    def rows(self, query: str) -> list[dict[str, Any]]:
        """질의 하나의 결과를 줄마다 JSON으로 받는다."""
        return [json.loads(line) for line in self.execute(f"SELECT row_to_json(r) FROM ({query}) r;")]

    def execute(self, statement: str) -> list[str]:
        assert self.psql.stdin and self.psql.stdout and self.psql.stderr
        with self.lock:
            self.psql.stdin.write(f"{statement}\n\\echo --end--\n".encode())
            self.psql.stdin.flush()
            lines: list[str] = []
            while True:
                raw = self.psql.stdout.readline()
                if not raw:
                    raise RuntimeError(f"psql이 끝났다: {self.psql.stderr.read().decode(errors='replace')}")
                line = raw.decode().rstrip("\r\n")
                if line == "--end--":
                    return lines
                if line:
                    lines.append(line)

    def close(self) -> None:
        """입력을 닫아 psql이 스스로 끝나게 한다. 열린 트랜잭션은 PostgreSQL이 되돌린다."""
        assert self.psql.stdin
        self.psql.stdin.close()
        try:
            self.psql.wait(10)
        except subprocess.TimeoutExpired:
            self.psql.kill()


class Run:
    """결과 폴더와 시각표. 시각은 모두 DB의 시계다. 노드와 DB는 같은 커널의 시계를 쓴다."""

    def __init__(self, out: Path) -> None:
        self.out = out
        self.db = Database()
        self.locker = Database()  # 잠글 연결. 적용은 몇 초면 끝나므로 미리 열어 둔다.

    def now(self) -> datetime:
        return at(self.db.rows("SELECT clock_timestamp() AS now")[0]["now"])

    def note(self, event: str, **detail: Any) -> datetime:
        now = self.now()
        line = json.dumps({"at": now.isoformat(), "event": event, **detail}, ensure_ascii=False, default=str)
        with (self.out / "timeline.jsonl").open("a", encoding="utf-8", newline="\n") as file:
            file.write(line + "\n")
        print(line, flush=True)
        return now

    def save(self, name: str, text: str) -> None:
        (self.out / name).write_text(text, encoding="utf-8", newline="\n")

    def incident(self, incident_id: str) -> dict[str, Any]:
        return self.db.rows(f"SELECT id, state, state_changed_at FROM incident WHERE id = '{incident_id}'")[0]

    def job(self, incident_id: str, kind: str) -> dict[str, Any] | None:
        """그 종류의 작업 가운데 마지막에 넣은 것."""
        found = self.db.rows(
            "SELECT id, kind, state, attempt, lease_owner, lease_expires_at FROM job"
            f" WHERE incident_id = '{incident_id}' AND kind = '{kind}' ORDER BY created_at DESC LIMIT 1"
        )
        return found[0] if found else None


def at(value: str) -> datetime:
    return datetime.fromisoformat(value)


def wait[T](what: str, probe: Callable[[], T | None], seconds: float, every: float = 0.2) -> T:
    found = poll(probe, seconds, every)
    if found is None:
        raise TimeoutError(f"{seconds}초를 기다려도 되지 않았다: {what}")
    return found


def poll[T](probe: Callable[[], T | None], seconds: float, every: float = 0.2) -> T | None:
    end = time.monotonic() + seconds
    while True:
        found = probe()
        if found or time.monotonic() >= end:
            return found or None
        time.sleep(every)


# ---- 실행기


def executors() -> dict[str, dict[str, Any]]:
    """떠 있는 실행기. 열쇠는 Pod의 IP다."""
    pods = json.loads(kubectl("-n", "defenseloop", "get", "pods", "-l", "app=waf-executor", "-o", "json"))["items"]
    return {
        pod["status"]["podIP"]: {
            "pod": pod["metadata"]["name"],
            "node": pod["spec"]["nodeName"],
            "container": status["containerID"].removeprefix("containerd://"),
            "ready": status["ready"],
            "restarts": status["restartCount"],
            "started": status["state"].get("running", {}).get("startedAt"),
        }
        for pod in pods
        if "podIP" in pod["status"]
        for status in pod["status"].get("containerStatuses", [])
        if "containerID" in status
    }


def running(executor: dict[str, Any]) -> bool:
    """노드가 죽어도 API 서버는 한동안 Ready로 답한다. 컨테이너가 도는지는 그 노드에서 본다."""
    inspect = f"crictl inspect --output go-template --template '{{{{.status.state}}}}' {executor['container']}"
    return node_shell(executor["node"], inspect, check=False).strip() == "CONTAINER_RUNNING"


def both_ready() -> dict[str, dict[str, Any]] | None:
    found = executors()
    nodes = {pod["node"] for pod in found.values() if pod["ready"] and running(pod)}
    return found if len(found) == len(WORKERS) and nodes == set(WORKERS) else None


def kill_process(executor: dict[str, Any]) -> None:
    """앱에게 정리할 틈을 주지 않는다. kubectl로 Pod를 지우면 SIGTERM이 먼저 간다."""
    inspect = f"crictl inspect --output go-template --template '{{{{.info.pid}}}}' {executor['container']}"
    node_shell(executor["node"], f"kill -9 $({inspect})")


class Hold:
    """테이블에 넣는 것을 막아 실행기를 정해 둔 지점에 세운다.

    policy_write_intent를 막으면 정책을 쓰기 직전에, policy_revision을 막으면 쓴 뒤 결과를 커밋하기 직전에 선다.
    앱 코드는 바꾸지 않는다. 막힌 트랜잭션은 사건 행과 작업 행을 잠그고 있어, 잠금을 풀어야 다른 실행기가 이어받는다.
    """

    def __init__(self, run: Run, table: str) -> None:
        self.run = run
        self.table = table
        self.held = True
        run.locker.execute(f"BEGIN; SET LOCAL lock_timeout = '10s'; LOCK TABLE {table} IN SHARE MODE;")

    def blocked(self) -> dict[str, Any] | None:
        found = self.run.db.rows(
            "SELECT a.pid, host(a.client_addr) AS ip, a.usename, a.xact_start FROM pg_locks l"
            " JOIN pg_stat_activity a ON a.pid = l.pid"
            f" WHERE NOT l.granted AND l.relation = '{self.table}'::regclass"
        )
        return found[0] if found else None

    def release(self) -> None:
        if self.held:
            self.run.locker.execute("ROLLBACK;")
            self.held = False


@contextmanager
def hold(run: Run, table: str) -> Iterator[Hold]:
    held = Hold(run, table)
    try:
        yield held
    finally:
        held.release()  # 실패해도 잠금을 남기지 않는다


def stop_at(run: Run, held: Hold, incident_id: str, kind: str, seconds: float) -> tuple[dict[str, Any], dict[str, Any]]:
    """실행기가 막힐 때까지 기다린다. 막힌 DB 세션의 주소로 어느 Pod인지 안다."""
    session = wait(f"{held.table}에서 막힌 실행기", held.blocked, seconds)
    # 이어받을 쪽이 떠 있어야 시험이 된다. 앞 장애에서 아직 돌아오지 않았으면 세워 둔 채 기다린다.
    victim = {
        **wait("실행기 둘이 Ready", both_ready, 300, 1)[session["ip"]],
        "ip": session["ip"],
        "pid": session["pid"],
        "stopped_since": session["xact_start"],
    }
    job = run.job(incident_id, kind)
    assert job is not None and job["state"] == "RUNNING", job
    left = (at(job["lease_expires_at"]) - run.now()).total_seconds()
    run.note(
        "실행기를 세움",
        table=held.table,
        incident=incident_id,
        victim=victim,
        job=job,
        lease_left_seconds=round(left, 1),
    )
    return victim, job


def sessions(run: Run, ip: str) -> list[dict[str, Any]]:
    """그 Pod에서 온 DB 세션. 노는 세션은 뺀다."""
    return run.db.rows(
        "SELECT pid, state, wait_event_type, wait_event, state_change, left(query, 60) AS query FROM pg_stat_activity"
        f" WHERE client_addr = '{ip}' AND state <> 'idle'"
    )


def last_claim(run: Run, ip: str, since: datetime) -> str | None:
    """그 Pod가 since 뒤에 작업을 물은 때. 할 일이 없어도 실행기는 1초마다 묻는다."""
    found = run.db.rows(
        f"SELECT max(state_change) AS at FROM pg_stat_activity WHERE client_addr = '{ip}'"
        f" AND state_change > '{since.isoformat()}' AND query LIKE 'SELECT id, kind, incident_id, payload%'"
    )
    return found[0]["at"] if found else None


def watch_takeover(run: Run, incident_id: str, before: dict[str, Any], fault: datetime, victim: dict[str, Any]) -> None:
    """시도 번호가 오를 때까지 본다. 죽은 실행기의 DB 세션이 사건 행을 잡고 있어 오르지 않으면 그 세션들을 끊는다."""

    def taken() -> dict[str, Any] | None:
        job = run.db.rows(
            f"SELECT id, kind, state, attempt, lease_owner, lease_expires_at FROM job WHERE id = '{before['id']}'"
        )[0]
        return job if job["attempt"] > before["attempt"] else None

    job = poll(taken, STUCK_AFTER)
    unaided = job is not None
    if job is None:
        run.note("이어받지 못함", seconds=STUCK_AFTER, sessions=sessions(run, victim["ip"]))
        # 잠금을 쥔 세션만 끊으면, 같은 행을 기다리던 lease 연장이 그 행을 이어서 잡는다.
        # 그사이 다시 뜬 실행기가 맺은 세션은 두고, 장애 전에 맺은 것만 끊는다.
        run.db.execute(
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity"
            f" WHERE client_addr = '{victim['ip']}' AND backend_start < '{fault.isoformat()}';"
        )
        run.note("남은 DB 세션을 모두 끊음", ip=victim["ip"])
        job = wait("세션을 끊은 뒤 이어받기", taken, LEASE + 30)
    # 청구할 때 lease를 지금부터 30초로 적는다. 그사이 의도를 남기며 lease를 늘렸으면 실제 청구보다 조금 늦게 나온다.
    claimed = at(job["lease_expires_at"]) - timedelta(seconds=LEASE)
    # 작업의 주인은 임의의 ID라 어느 Pod인지 모른다. 이어받으면 정책부터 읽으므로 감사 로그에서 찾는다.
    readers = poll(lambda: [c["pod"] for c in policy_calls() if c["pod"] and at(c["at"]) >= claimed], 20, 1) or [None]
    nodes = json.loads(kubectl("get", "nodes", "-o", "json"))["items"]
    ready = {
        node["metadata"]["name"]: next(c["status"] for c in node["status"]["conditions"] if c["type"] == "Ready")
        for node in nodes
    }
    run.note(
        "이어받음",
        incident=incident_id,
        job=job,
        after_fault_seconds=round((claimed - fault).total_seconds(), 1),
        unaided=unaided,
        by=readers[0],
        victim=victim["pod"],
        nodes_ready=ready,
        pods={pod["pod"]: pod["node"] for pod in executors().values()},
    )


def finished(run: Run, incident_id: str, seconds: float = 600) -> str:
    def end() -> str | None:
        state: str = run.incident(incident_id)["state"]
        return state if state in DONE else None

    state = wait("사건이 끝나기", end, seconds, 1)
    run.note("사건이 끝남", incident=incident_id, state=state)
    return state


def in_state(run: Run, incident_id: str, state: str) -> Callable[[], bool | None]:
    return lambda: run.incident(incident_id)["state"] == state or None


def before_change_saved(run: Run, incident_id: str) -> Callable[[], bool | None]:
    """바꾸기 전 정책을 저장한 뒤에 막아야 한다. 먼저 막으면 APPLY에서 선다."""
    query = f"SELECT 1 AS found FROM policy_revision WHERE incident_id = '{incident_id}' AND kind = 'BEFORE_CHANGE'"
    return lambda: bool(run.db.rows(query)) or None


# ---- 장애


def pod_killed_after_write(run: Run, incident_id: str) -> None:
    """정책은 바뀌었고 결과는 커밋되지 않은 때 실행기 프로세스를 죽인다."""
    with hold(run, "policy_revision") as held:
        victim, job = stop_at(run, held, incident_id, "CHANGE_POLICY", 180)
        kill_process(victim)
        fault = run.note("장애: 프로세스를 SIGKILL로 끝냄", victim=victim["pod"])
        held.release()
    watch_takeover(run, incident_id, job, fault, victim)
    finished(run, incident_id)


def node_killed_after_write(run: Run, incident_id: str) -> None:
    """같은 때 노드를 통째로 죽인다. 그 뒤 되돌리는 중에 실행기 둘을 모두 죽인다."""
    with hold(run, "policy_revision") as held:
        victim, job = stop_at(run, held, incident_id, "CHANGE_POLICY", 180)
        run_docker("kill", victim["node"])
        fault = run.note("장애: 노드를 죽임", node=victim["node"], victim=victim["pod"])
        held.release()
    run.note("죽은 실행기의 DB 세션", sessions=sessions(run, victim["ip"]))
    watch_takeover(run, incident_id, job, fault, victim)
    # 적용의 의도는 이미 남았다. 이제 막으면 되돌리기의 의도를 남기기 직전에 선다.
    wait("켜지기를 기다리는 상태", in_state(run, incident_id, "VERIFYING"), 60)
    with hold(run, "policy_write_intent") as held:
        run_docker("start", victim["node"])
        run.note("죽인 노드를 다시 켬", node=victim["node"])
        victim, job = stop_at(run, held, incident_id, "ROLLBACK", 400)
        both = executors()
        for executor in both.values():
            kill_process(executor)
        fault = run.note(
            "장애: 되돌리는 중에 실행기 둘을 모두 SIGKILL로 끝냄",
            pods=[executor["pod"] for executor in both.values()],
            incident=run.incident(incident_id),
            job=run.job(incident_id, "ROLLBACK"),
        )
        held.release()
    wait("죽은 실행기의 DB 세션이 끝나기", lambda: not sessions(run, victim["ip"]), 60)
    run.note("멈춘 상태", incident=run.incident(incident_id), job=run.job(incident_id, "ROLLBACK"))
    watch_takeover(run, incident_id, job, fault, victim)
    finished(run, incident_id)


def node_cut_after_write(run: Run, incident_id: str) -> None:
    """실행기는 살아 있는데 노드의 통신만 끊긴다. 전원이 나간 것처럼 연결을 닫는 패킷도 오지 않는다."""
    with hold(run, "policy_revision") as held:
        victim, job = stop_at(run, held, incident_id, "CHANGE_POLICY", 180)
        try:
            node_shell(victim["node"], CUT.format("-I"))
            fault = run.note("장애: 노드의 통신을 모두 버림", node=victim["node"], victim=victim["pod"])
            held.release()
            watch_takeover(run, incident_id, job, fault, victim)
        finally:
            node_shell(victim["node"], CUT.format("-D"))
            restored = run.note("통신을 되살림", node=victim["node"])
    finished(run, incident_id)
    # 끊긴 사이 DB가 세션을 닫으면 그 신호가 닿지 않아, 실행기가 옛 연결의 답을 끝없이 기다릴 수 있다.
    asked = poll(lambda: last_claim(run, victim["ip"], restored), 60, 1)
    run.note(BACK, incident=incident_id, victim=victim["pod"], at_claim=asked or "60초 안에 묻지 않음")


def late_write(run: Run, incident_id: str) -> None:
    """정책을 쓰는 요청이 길에서 늦어지고, 그사이 다른 실행기가 이어받아 먼저 쓴다.

    요청을 API 서버 앞에서 버리고 노드를 얼린다. 얼린 것은 프로세스라 커널은 요청을 계속 다시 보낸다.
    이어받은 쪽이 쓴 뒤에 길을 열면, 늦은 요청이 그제야 API 서버에 닿는다.
    """
    addresses = {node: node_ip(node) for node in WORKERS}
    paused = opened = False
    with hold(run, "policy_write_intent") as held:
        victim, job = stop_at(run, held, incident_id, "CHANGE_POLICY", 180)
        # 노드가 주소를 바꿔 내보낼 수도 있어 Pod와 노드의 주소를 모두 막는다.
        sources = f"{victim['ip']} {addresses[victim['node']]}"
        try:
            node_shell(CONTROL_PLANE, API_CUT.format("-I", sources))
            # 앱의 HTTP 연결은 30초를 놀면 닫힌다. 새로 맺어야 하면 쓰는 요청은 아예 나가지 않는다.
            seconds = (run.now() - at(victim["stopped_since"])).total_seconds()
            run.note("API 서버로 가는 길을 막음", stopped_seconds=round(seconds, 1))
            assert seconds < 20, f"{seconds}초를 세워 뒀다. 늦은 쓰기가 만들어지지 않는다"
            held.release()
            intent = f"SELECT from_sha256, to_sha256 FROM policy_write_intent WHERE incident_id = '{incident_id}'"
            wait("의도가 커밋되기", lambda: run.db.rows(intent), 5, 0.1)
            time.sleep(1)  # 의도를 커밋하면 바로 요청을 보낸다. 앱은 응답을 7초까지 기다린다.
            run_docker("pause", victim["node"])
            paused = True
            fault = run.note(
                "장애: 쓰는 요청이 길에서 버려지고 노드가 얼어붙음", node=victim["node"], victim=victim["pod"]
            )
            watch_takeover(run, incident_id, job, fault, victim)
            wait("이어받은 쪽이 쓰기", in_state(run, incident_id, "VERIFYING"), 60)
            opened_at = run.note("길을 엶. 늦은 요청이 닿기를 기다림")
            node_shell(CONTROL_PLANE, API_CUT.format("-D", sources))
            opened = True
            late = poll(lambda: [w for w in writes() if w["pod"] == victim["pod"] and at(w["at"]) > opened_at], 120, 2)
            run.note("늦은 쓰기", found=late or "120초 안에 오지 않음")
        finally:
            if not opened:
                node_shell(CONTROL_PLANE, API_CUT.format("-D", sources), check=False)
            if paused:
                run_docker("unpause", victim["node"])
                run.note("노드를 녹임", node=victim["node"])
    finished(run, incident_id)


def run_docker(action: str, node: str) -> None:
    run("docker", action, node)


def node_ip(node: str) -> str:
    return run("docker", "inspect", node, "--format", '{{(index .NetworkSettings.Networks "kind").IPAddress}}').strip()


# ---- 기록


def policy_calls() -> list[dict[str, Any]]:
    """API 서버의 감사 로그에서 정책 ConfigMap을 부른 것. 앱의 기록과 따로 남은 증거다."""
    calls = []
    for line in node_shell(CONTROL_PLANE, f"cat {AUDIT_LOG}").splitlines():
        event = json.loads(line)
        extra = event["user"].get("extra", {})
        calls.append(
            {
                "at": event["requestReceivedTimestamp"],
                "verb": event["verb"],
                "user": event["user"]["username"],
                "pod": (extra.get("authentication.kubernetes.io/pod-name") or [None])[0],
                "code": event.get("responseStatus", {}).get("code"),
            }
        )
    return calls


def writes() -> list[dict[str, Any]]:
    return [
        call
        for call in policy_calls()
        if call["verb"] not in ("get", "list", "watch") and "waf-executor" in call["user"]
    ]


def dump(run: Run) -> None:
    """DB의 기록과 실행기 로그를 결과 폴더에 옮긴다. 시험용 클러스터를 지우면 다시 볼 수 없다."""
    queries = {
        "incidents": "SELECT id, title, state, created_at, state_changed_at FROM incident ORDER BY created_at",
        "jobs": "SELECT id, incident_id, kind, state, attempt, last_error, created_at, updated_at FROM job"
        " WHERE incident_id IS NOT NULL ORDER BY created_at",
        "transitions": "SELECT id, occurred_at, subject_id, actor, action, from_state, to_state, reason FROM audit_log"
        " ORDER BY id",
        "revisions": "SELECT id, incident_id, kind, spec_sha256, lock_token, created_at FROM policy_revision"
        " ORDER BY created_at",
        "intents": "SELECT * FROM policy_write_intent ORDER BY created_at",
        "analyses": "SELECT id, incident_id, analyzer, received_at FROM analysis_result ORDER BY received_at",
        "changes": "SELECT p.incident_id, c.rule_action, c.rule_ids, c.base_sha256 FROM policy_change c"
        " JOIN analysis_result p ON p.id = c.analysis_result_id ORDER BY c.created_at",
        "model-calls": "SELECT * FROM model_call ORDER BY recorded_at",
    }
    for name, query in queries.items():
        run.save(f"{name}.jsonl", "".join(json.dumps(row, ensure_ascii=False) + "\n" for row in run.db.rows(query)))
    run.save("policy-calls.jsonl", "".join(json.dumps(call) + "\n" for call in policy_calls()))
    for executor in executors().values():
        for previous in (False, True):
            args = ["-n", "defenseloop", "logs", executor["pod"], "--timestamps", *(["--previous"] if previous else [])]
            text = kubectl(*args, check=False)
            if text:
                run.save(f"{executor['node']}{'-previous' if previous else ''}.log", text)


# ---- 단계


class Fault(NamedTuple):
    inject: Callable[[Run, str], None]
    path: str  # 사건은 경로와 걸린 규칙으로 묶인다. 경로가 다르면 사건도 따로 생긴다.
    attack: str
    end: str
    writes: int
    takeovers: int
    conflict: bool = False  # 죽은 실행기의 늦은 쓰기가 409로 거절돼야 한다


FAULTS = {
    # 실행기 둘을 함께 죽인다. 자꾸 죽은 컨테이너는 kubelet이 점점 늦게 띄우므로, 다른 장애로 죽이기 전에 한다.
    "node-killed": Fault(node_killed_after_write, "/failover/first", SQL_INJECTION, "ROLLED_BACK", 2, 2),
    "pod-killed": Fault(pod_killed_after_write, "/failover/second", SQL_INJECTION, "ROLLED_BACK", 2, 1),
    "node-cut": Fault(node_cut_after_write, "/failover/third", SQL_INJECTION, "ROLLED_BACK", 2, 1),
    # 정책을 바꾼 채로 끝난다. 먼저 하면 나머지의 기준 정책이 달라지므로 마지막에 한다.
    "late-write": Fault(late_write, "/failover/last", SCRIPT, "RESOLVED", 1, 1, conflict=True),
}


def tried(run: Run, name: str) -> list[str]:
    """공격 요청을 보낸 경로. 끝나지 않은 사건에는 같은 경로의 새 요청이 합쳐지므로, 다시 할 때는 바꾼다."""
    file = run.out / "timeline.jsonl"
    events = [json.loads(line) for line in file.read_text(encoding="utf-8").splitlines()] if file.exists() else []
    return [event["path"] for event in events if event["event"] == "공격 요청" and event["fault"] == name]


def newest(run: Run, path: str, since: str = "-infinity") -> dict[str, Any] | None:
    found = run.db.rows(
        f"SELECT id, title, state FROM incident WHERE title LIKE '% {path} %' AND created_at > '{since}'"
        " ORDER BY created_at DESC LIMIT 1"
    )
    return found[0] if found else None


def check_placement() -> None:
    """worker에는 실행기와 노드마다 뜨는 것만 있어야 한다. DNS나 DB가 있으면 노드를 죽일 때 함께 죽는다."""
    pods = json.loads(kubectl("get", "pods", "-A", "-o", "json"))["items"]
    strays = [
        pod["metadata"]["name"]
        for pod in pods
        if pod["spec"].get("nodeName") in WORKERS
        and pod["metadata"].get("labels", {}).get("app") != "waf-executor"
        and pod["metadata"].get("ownerReferences", [{}])[0].get("kind") != "DaemonSet"
    ]
    assert not strays, f"worker에 다른 Pod가 있다: {strays}"


def rehearse(run: Run) -> None:
    """승인을 받기 전에, 장애를 일으키고 되돌리는 것이 이 클러스터에서 되는지 하나씩 본다."""
    both = wait("실행기 둘이 서로 다른 노드에서 Ready", both_ready, 120, 2)
    check_placement()
    first, second = both.values()
    run.note("시작", executors=both, images=image_ids(), source=source())

    other = Database()
    with hold(run, "policy_revision") as held:
        inserting = threading.Thread(
            target=other.execute, args=["BEGIN; LOCK TABLE policy_revision IN ROW EXCLUSIVE MODE; ROLLBACK;"]
        )
        inserting.start()
        run.note("잠금에 막힘", session=wait("막힌 세션", held.blocked, 10))
        held.release()
        inserting.join(10)
        assert not inserting.is_alive(), "잠금을 풀었는데 막힌 세션이 풀리지 않는다"
    other.close()

    asked = run.now()
    kubectl("-n", "lab", "get", "configmap", "coraza-policy", "-o", "name")
    recorded = wait("감사 로그에 남기", lambda: [c for c in policy_calls() if at(c["at"]) >= asked], 10, 1)
    run.note("감사 로그", calls=recorded)

    started = run.now()
    kill_process(first)
    wait("죽은 컨테이너가 다시 Ready", restarted(first), 180, 1)
    run.note("SIGKILL 뒤 다시 Ready", seconds=round((run.now() - started).total_seconds(), 1))

    node_shell(second["node"], CUT.format("-I"))
    try:
        run.note("통신을 끊음", node=second["node"])
        unready = poll(lambda: node_ready(second["node"]) != "True", 120, 2)
        # 노드가 Ready가 아니게 되기까지 50초쯤이다. 앱의 상태 확인이 막혔다면 30초에 이미 다시 떴다.
        alive = running(second)
        run.note("끊긴 뒤", node_unready=unready, still_running=alive)
        assert unready, "통신을 끊었는데 노드가 계속 Ready다"
        assert alive, "실행기가 다시 떴다. 노드 안의 상태 확인까지 막혔다"
    finally:
        node_shell(second["node"], CUT.format("-D"))
    wait("통신을 되살린 뒤 Ready", both_ready, 180, 2)

    address = node_ip(second["node"])
    node_shell(CONTROL_PLANE, API_CUT.format("-I", address))
    try:
        time.sleep(15)  # kubelet이 10초마다 API 서버를 부른다. 그 요청이 버려진 채로 얼린다.
        run_docker("pause", second["node"])
        try:
            time.sleep(1)
            before_freeze = int(node_shell(CONTROL_PLANE, API_DROPPED))
            time.sleep(30)
            resent = int(node_shell(CONTROL_PLANE, API_DROPPED)) - before_freeze
        finally:
            run_docker("unpause", second["node"])
    finally:
        node_shell(CONTROL_PLANE, API_CUT.format("-D", address))
    run.note("얼린 30초 동안 API 서버 앞에서 버린 패킷", dropped_before=before_freeze, dropped_while_frozen=resent)
    assert resent > 0, "얼린 노드가 다시 보내지 않는다. late-write를 이 방법으로 만들 수 없다"
    wait("녹인 뒤 Ready", both_ready, 180, 2)

    ip = next(ip for ip, executor in executors().items() if executor["node"] == second["node"])
    opened = f"SELECT count(*) AS n FROM pg_stat_activity WHERE client_addr = '{ip}'"
    before = run.db.rows(opened)[0]["n"]
    run_docker("kill", second["node"])
    killed = run.now()
    closed = poll(lambda: run.db.rows(opened)[0]["n"] == 0, 60)
    run.note(
        "노드를 죽인 뒤 DB 세션",
        before=before,
        left=run.db.rows(opened)[0]["n"],
        closed_after_seconds=round((run.now() - killed).total_seconds(), 1) if closed else None,
    )
    run_docker("start", second["node"])
    started = run.now()
    wait("죽인 노드의 실행기가 다시 Ready", restarted(second), 300, 2)
    wait("실행기 둘이 Ready", both_ready, 120, 2)
    run.note("노드를 다시 켠 뒤 Ready", seconds=round((run.now() - started).total_seconds(), 1))
    print("\n예행연습이 끝났다. 여기까지 되면 incidents로 넘어간다.")


def restarted(executor: dict[str, Any]) -> Callable[[], bool | None]:
    """같은 노드에 다른 컨테이너가 떠서 Ready인지 본다."""

    def probe() -> bool | None:
        return (
            any(
                now["node"] == executor["node"]
                and now["container"] != executor["container"]
                and now["ready"]
                and running(now)
                for now in executors().values()
            )
            or None
        )

    return probe


def node_ready(node: str) -> str:
    return kubectl("get", "node", node, "-o", "jsonpath={.status.conditions[?(@.type=='Ready')].status}")


def incidents(run: Run, names: list[str]) -> None:
    """모델이 꺼진 채 공격 요청을 보낸다. 세 번 묻고 답이 없으면 규칙이 분석해 승인 대기까지 간다."""
    wait("실행기 둘이 서로 다른 노드에서 Ready", both_ready, 60, 2)
    check_placement()
    analysis = kubectl("-n", "defenseloop", "get", "configmap", "analysis", "-o", "jsonpath={.data}")
    assert "AGENT_URL" in analysis, f"에이전트에게 묻지 않는 설정이다: {analysis}"
    run.note("시작", analysis=analysis, executors=executors(), images=image_ids(), source=source())
    going = run.db.rows(f"SELECT id, title, state FROM incident WHERE state IN {RESPONDING}")
    assert not going, f"대응이 끝나지 않은 사건이 있다: {going}"
    left = kubectl("-n", "lab", "get", "configmap", "coraza-policy", "-o", "jsonpath={.data}")
    assert not left.strip(" {}"), "앞의 대응이 바꾼 정책이 남아 있다. 공격이 막혀 사건이 달라진다"
    # 두 번째부터는 경로 끝에 글자를 붙인다. 숫자는 사건을 묶을 때 {n}으로 바뀐다.
    paths = {name: FAULTS[name].path + "".join("-again" for _ in tried(run, name)) for name in names}
    begin = run.now().isoformat()
    forward = subprocess.Popen(
        ["kubectl", "--context", f"kind-{CLUSTER}", "-n", "lab", "port-forward", "service/coraza", "18190:8080"],
        stdout=subprocess.DEVNULL,
    )
    try:
        wait("Coraza에 닿기", lambda: send("/", "") == 200 or None, 30, 1)
        for name, path in paths.items():
            attack = FAULTS[name].attack
            run.note("공격 요청", fault=name, path=path, query=attack, status=send(path, attack))
    finally:
        forward.kill()

    def settled() -> list[dict[str, Any]] | None:
        new = [row for path in paths.values() if (row := newest(run, path, begin))]
        return new if len(new) == len(names) and all(row["state"] in ("VALIDATED", *DONE) for row in new) else None

    # 로그를 1분마다 읽고, 요청을 1분 모으고, 분석을 세 번 시도한다.
    found = wait("사건이 모두 승인 대기", settled, 900, 5)
    ids = ", ".join(f"'{row['id']}'" for row in found)
    answered = run.db.rows(f"SELECT incident_id, analyzer FROM analysis_result WHERE incident_id IN ({ids})")
    asked = run.db.rows(f"SELECT incident_id, attempt, outcome, reason FROM model_call WHERE incident_id IN ({ids})")
    run.note("분석이 끝남", incidents=found, answered=answered, asked=asked)
    dump(run)
    assert all(row["state"] == "VALIDATED" for row in found), "승인을 기다리지 않는 사건이 있다"
    assert all(row["analyzer"] == "RULES" for row in answered), "규칙이 분석하지 않은 사건이 있다"
    # 연결을 거절당하면 앞의 것, 답이 없으면 뒤의 것이다. 어느 쪽이든 모델 서버에 닿지 못했다.
    readers = {call["pod"] for call in policy_calls() if "waf-executor" in call["user"]}
    assert readers and None not in readers, f"감사 로그에 실행기 Pod의 이름이 없다: {readers}"
    reasons = {row["reason"] for row in asked}
    assert reasons and reasons <= {"MODEL_UNAVAILABLE", "MODEL_TIMEOUT"}, f"다른 이유로 실패했다: {reasons}"


def source() -> dict[str, Any]:
    """커밋하지 않은 변경이 있으면 그 파일 이름도 남긴다."""
    changed = run("git", "-c", "core.quotepath=off", "status", "--porcelain").splitlines()
    return {"commit": run("git", "rev-parse", "HEAD").strip(), "uncommitted": changed}


def settings(run: Run) -> dict[str, Any]:
    """끊긴 연결을 알아채는 데 쓰는 설정. 비어 있으면 이미지의 application.yaml을 따른다(02006b2까지는 값이 없었다)."""
    role = run.db.rows("SELECT rolconfig FROM pg_roles WHERE rolname = 'defenseloop_waf_executor'")[0]["rolconfig"]
    env = "jsonpath={.spec.template.spec.containers[0].env[?(@.name=='DB_URL')].value}"
    return {"role": role, "db_url": kubectl("-n", "defenseloop", "get", "deployment", "waf-executor", "-o", env)}


def image_ids() -> dict[str, str]:
    names = ("defenseloop/control-plane:local", "defenseloop/agent:local")
    return {name: run("docker", "image", "inspect", name, "--format", "{{.Id}} {{.Created}}").strip() for name in names}


def send(path: str, query: str) -> int | None:
    # IP로 부르면 모든 요청이 920350에도 걸린다. 이름으로 부른다.
    url = f"http://localhost:18190{path}" + (f"?q={urllib.parse.quote(query)}" if query else "")
    try:
        # 앞의 시험과 같은 헤더. Python의 기본 헤더는 다른 규칙에 걸릴 수 있다.
        request = urllib.request.Request(url, headers={"User-Agent": "curl/8.0", "Accept": "*/*"})
        with urllib.request.urlopen(request, timeout=10) as answer:
            return int(answer.status)
    except urllib.error.HTTPError as error:
        return error.code
    except OSError:
        return None


def faults(run: Run, names: list[str]) -> None:
    """사건을 하나씩 승인받는다. 도중에 깨져도 승인하지 않은 사건은 그대로 남아, 그 장애부터 다시 할 수 있다."""
    try:
        for name in names:
            fault = FAULTS[name]
            wait("실행기 둘이 서로 다른 노드에서 Ready", both_ready, 300, 2)
            if name == "node-killed":
                print("실행기 둘이 10분 넘게 떠 있기를 기다린다. 다시 뜨는 시간이 앞의 재시작 때문에 늘지 않게 한다.")
                wait("실행기 둘이 10분 넘게 떠 있기", lambda: long_running(run), 900, 10)
            paths = tried(run, name)
            incident = newest(run, paths[-1]) if paths else None
            assert incident and incident["state"] == "VALIDATED", f"승인을 기다리는 사건이 아니다: {incident}"
            print(f"\n[{name}] 콘솔에서 이 사건 하나만 승인한다: {incident['title']}", flush=True)
            wait("승인", in_state(run, incident["id"], "APPLYING"), 1800)
            run.note("적용 시작", fault=name, incident=incident, settings=settings(run))
            wait("바꾸기 전 정책이 저장되기", before_change_saved(run, incident["id"]), 60, 0.1)
            fault.inject(run, incident["id"])
    finally:
        dump(run)


def long_running(run: Run) -> bool | None:
    """kubelet은 컨테이너가 10분 동안 멀쩡하면 다시 띄우기까지의 대기를 처음으로 되돌린다."""
    limit = run.now() - timedelta(minutes=10)
    found = both_ready() or {}
    return (bool(found) and all(at(executor["started"]) < limit for executor in found.values())) or None


def relocate(run: Run) -> None:
    """실행기가 있는 노드를 죽이고 7분 동안 노드와 Pod의 상태가 바뀔 때마다 적는다."""
    executor = next(iter(wait("실행기 둘이 Ready", both_ready, 60, 2).values()))
    run_docker("kill", executor["node"])
    killed = run.note("장애: 노드를 죽임(옮겨지는 시간)", node=executor["node"], pod=executor["pod"])
    last = None
    try:
        while run.now() - killed < timedelta(minutes=7):
            node = node_ready(executor["node"])
            columns = "NAME:.metadata.name,NODE:.spec.nodeName,PHASE:.status.phase,DELETED:.metadata.deletionTimestamp"
            pods = kubectl(
                "-n",
                "defenseloop",
                "get",
                "pods",
                "-l",
                "app=waf-executor",
                "--no-headers",
                "-o",
                f"custom-columns={columns}",
            )
            state = {"node_ready": node, "pods": sorted(" ".join(line.split()) for line in pods.splitlines())}
            if state != last:
                run.note("상태가 바뀜", after_seconds=round((run.now() - killed).total_seconds(), 1), **state)
                last = state
            time.sleep(1)
    finally:
        run_docker("start", executor["node"])
        run.note("죽인 노드를 다시 켬", node=executor["node"])


def report(out: Path) -> None:
    """저장한 파일만 읽는다. 클러스터를 지운 뒤에도 다시 셀 수 있다."""

    def read(name: str) -> list[dict[str, Any]]:
        return [json.loads(line) for line in (out / name).read_text(encoding="utf-8").splitlines()]

    timeline = read("timeline.jsonl")
    calls = [call for call in read("policy-calls.jsonl") if call["verb"] not in ("get", "list", "watch")]
    from_app = [call for call in calls if "waf-executor" in call["user"]]
    revisions, moves, jobs = read("revisions.jsonl"), read("transitions.jsonl"), read("jobs.jsonl")
    states = {row["id"]: row["state"] for row in read("incidents.jsonl")}
    analyzers = {row["incident_id"]: row["analyzer"] for row in read("analyses.jsonl")}
    started = [event for event in timeline if event["event"] == "적용 시작"]

    def applying(event: dict[str, Any]) -> datetime:
        incident = event["incident"]["id"]
        return min(at(m["occurred_at"]) for m in moves if m["subject_id"] == incident and m["to_state"] == "APPLYING")

    begins = [applying(event) for event in started]
    results = []
    for order, event in enumerate(started):
        incident, fault = event["incident"]["id"], FAULTS[event["fault"]]
        # 사건은 하나씩 돈다. 다음 사건이 시작할 때까지를 이 사건의 것으로 센다. 끝난 뒤에 늦게 온 쓰기도 들어간다.
        until = begins[order + 1] if order + 1 < len(begins) else None
        during = [c for c in from_app if at(c["at"]) >= begins[order] and (until is None or at(c["at"]) < until)]
        accepted = [call for call in during if call["code"] == 200]
        passed = [m["to_state"] for m in moves if m["subject_id"] == incident and m["action"] == "INCIDENT_TRANSITION"]
        recorded = [
            r["kind"] for r in revisions if r["incident_id"] == incident and r["kind"] in ("APPLIED", "ROLLED_BACK")
        ]
        rejected = [call for call in during if call["code"] != 200]
        taken = [e for e in timeline if e["event"] == "이어받음" and e["incident"] == incident]
        late = [call for call in rejected if call["code"] == 409 and call["pod"] in {e["victim"] for e in taken}]
        results.append(
            {
                "fault": event["fault"],
                "incident": incident,
                "analyzer": analyzers.get(incident),
                "states": passed,
                "end_state": states[incident],
                "expected_end_state": fault.end,
                "expected_writes": fault.writes,
                "writes_accepted_by_api_server": [{k: c[k] for k in ("at", "pod")} for c in accepted],
                "writes_rejected_by_api_server": rejected,
                "writes_recorded_by_app": recorded,
                "attempts_over_one": {
                    j["kind"]: j["attempt"] for j in jobs if j["incident_id"] == incident and j["attempt"] > 1
                },
                "takeovers": [
                    {
                        "job": e["job"]["kind"],
                        "after_fault_seconds": e["after_fault_seconds"],
                        "unaided": e["unaided"],
                        "victim": e["victim"],
                        "by": e["by"],
                    }
                    for e in taken
                ],
                # node-cut에서만 있다. 끊겼던 실행기가 통신이 돌아온 뒤 다시 일했는지다.
                "victim_back": [e["at_claim"] for e in timeline if e["event"] == BACK and e["incident"] == incident],
                "settings": event.get("settings"),
                # 셋을 나눠 적는다. 장애가 일어나지 않았거나 도와줘서 끝난 것이 정상으로 읽히면 안 된다.
                "fault_took_effect": len(taken) == fault.takeovers
                and all(e["by"] not in (None, e["victim"]) for e in taken)
                and bool(late) == fault.conflict,
                "recovered_unaided": len(taken) == fault.takeovers and all(e["unaided"] for e in taken),
                "no_duplicate_no_loss": states[incident] == fault.end
                and len(accepted) == len(recorded) == fault.writes
                and len(passed) == len(set(passed)),
            }
        )
    summary = {
        "faults": results,
        "faults_not_run": [name for name in FAULTS if name not in {result["fault"] for result in results}],
        "app_writes_before_first_fault": [c for c in from_app if not begins or at(c["at"]) < begins[0]],
        "writes_by_others": [call for call in calls if call not in from_app],
        "unfinished_jobs": [job for job in jobs if job["state"] in ("READY", "RUNNING")],
        "unfinished_incidents": {i: state for i, state in states.items() if state not in DONE},
    }
    text = json.dumps(summary, ensure_ascii=False, indent=2) + "\n"
    (out / "report.json").write_text(text, encoding="utf-8", newline="\n")
    print(text)


def main() -> None:
    step, out, names = (sys.argv[1], Path(sys.argv[2]), sys.argv[3:]) if len(sys.argv) > 2 else ("", Path(), [])
    if step == "report":
        report(out)
        return
    if step not in ("rehearse", "incidents", "faults", "relocate") or not set(names) <= set(FAULTS):
        sys.exit(__doc__)
    if "KUBECONFIG" not in os.environ:
        sys.exit("KUBECONFIG가 없다. up.sh에 준 작업 폴더의 kubeconfig를 가리킨다.")
    out.mkdir(parents=True, exist_ok=True)
    if step in ("rehearse", "incidents") and not names and any(out.iterdir()):
        sys.exit(f"{out}이 비어 있지 않다. 앞 실행의 결과와 섞인다.")
    current = Run(out)
    if step == "rehearse":
        rehearse(current)
    elif step == "relocate":
        relocate(current)
    else:
        (incidents if step == "incidents" else faults)(current, names or list(FAULTS))


if __name__ == "__main__":
    main()
