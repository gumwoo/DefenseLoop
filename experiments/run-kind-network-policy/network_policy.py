"""시험용 kind(defenseloop-network-policy)에서 네트워크 정책 실행기의 권한, 대응, 이어받기를 보고 기록한다.

기대하는 결과와 순서는 README.md에 있다. 저장소 루트에서 실행한다. KUBECONFIG는 up.sh가 만든 파일을 가리켜야 한다.

  network_policy.py admission <폴더>                  실행기 계정으로 되는 요청과 거절되는 요청
  network_policy.py delay <폴더>                      정책을 쓴 뒤 막히고 열릴 때까지의 시간
  network_policy.py empty <폴더>                      연결할 Pod가 없는 Service의 판정
  network_policy.py netassert <폴더> <netassert 파일> 같은 상태를 netassert와 프로브로 견준다
  network_policy.py incident <폴더> <사건...>         사건을 만들고 승인을 기다려 끝까지 본다
  network_policy.py timeouts <폴더>                   DB 연결의 시간 제한 두 개

사건의 이름은 resolved, killed, already-blocked, rolled-back이다.
rolled-back은 사람에게 가는 상태로 끝나 같은 목적지의 다음 사건을 막으므로 마지막에 한다.
"""

import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any, NamedTuple

sys.path.insert(0, str(Path(__file__).parents[1] / "run-kind-failover"))
import failover
from failover import DONE, LEASE, Run, at, before_change_saved, hold, kubectl, node_shell, poll, wait

CLUSTER = "defenseloop-network-policy"
NODE = f"{CLUSTER}-control-plane"
failover.CLUSTER = CLUSTER
failover.CONTROL_PLANE = NODE

EXECUTOR = "system:serviceaccount:defenseloop:network-policy-executor"
ADMISSION_POLICY = "defenseloop-network-policy-executor"
SCANNER = (
    "docker.io/controlplane/netassertv2-l4-client:v1.0.11"
    "@sha256:794b8e06780cd9b77371e79361639443bdb7ff96a67f6702a023f67c292c86b7"
)
PROXY = 18191
SERVICES = ("web", "orders", "ledger")
CHECKS = (("web", "orders:8080"), ("ledger", "orders:8080"), ("orders", "ledger:5432"), ("web", "ledger:5432"))

Json = dict[str, Any]
PORTS = [{"protocol": "TCP", "port": 5432}]


def role(name: str) -> Json:
    return {"podSelector": {"matchLabels": {"network-role": name}}}


def ingress(*sources: Json) -> Json:
    return {"spec": {"ingress": [{"from": list(sources), "ports": PORTS}]}}


ANYONE: Json = {"ipBlock": {"cidr": "0.0.0.0/0"}}
NARROW = ingress(role("orders"))  # deploy/base/shop의 ledger-ingress와 같다
WITH_WEB = ingress(role("orders"), role("web"))
WHOLE_NAMESPACE = ingress({"podSelector": {}})


# ---- API 서버


class Answer(NamedTuple):
    code: int
    message: str
    body: Json

    def outcome(self) -> str:
        """무엇이 거절했는지까지 본다. API 서버가 모양이 틀렸다고 거절한 것을 권한이 막은 것으로 세지 않는다."""
        if self.code < 300:
            return ACCEPTED
        if f"ValidatingAdmissionPolicy '{ADMISSION_POLICY}'" in self.message:
            return POLICY
        if self.code == 403 and f'User "{EXECUTOR}" cannot' in self.message:
            return RBAC
        return f"다른 거절({self.code})"


ACCEPTED, POLICY, RBAC = "받음", "승인 정책", "RBAC"


class Api:
    """kubectl proxy로 API 서버를 바로 부른다. kubectl patch는 먼저 읽고 쓰므로 쓰기만 거절되는지 볼 수 없다."""

    def __init__(self) -> None:
        self.proxy = subprocess.Popen(
            ["kubectl", "--context", f"kind-{CLUSTER}", "proxy", f"--port={PROXY}"], stdout=subprocess.DEVNULL
        )
        try:
            wait("kubectl proxy", self.ready, 20)
        except BaseException:
            self.close()
            raise

    def ready(self) -> bool | None:
        # 앞 실행의 proxy가 포트를 쥐고 있으면 새 것은 바로 끝난다. 옛것의 답을 받지 않는다.
        if self.proxy.poll() is not None:
            raise RuntimeError(f"kubectl proxy가 끝났다. {PROXY} 포트를 쓰는 것이 있는지 본다")
        try:
            return self.call("GET", policy("ledger-ingress")).code == 200 or None
        except OSError:
            return None

    def call(self, method: str, path: str, body: Json | None = None, user: str = "", dry_run: bool = False) -> Answer:
        kind = "application/merge-patch+json" if method == "PATCH" else "application/json"
        request = urllib.request.Request(
            f"http://127.0.0.1:{PROXY}{path}{'?dryRun=All' if dry_run else ''}",
            method=method,
            data=None if body is None else json.dumps(body).encode(),
            headers={"Content-Type": kind, **({"Impersonate-User": user} if user else {})},
        )
        try:
            with urllib.request.urlopen(request, timeout=20) as answer:
                return Answer(answer.status, "", json.loads(answer.read()))
        except urllib.error.HTTPError as error:
            status = json.loads(error.read())
            return Answer(error.code, status.get("message", ""), status)

    def write(self, body: Json, name: str = "ledger-ingress") -> None:
        """시험의 준비로 관리자가 고친다."""
        answer = self.call("PATCH", policy(name), body)
        assert answer.code == 200, answer

    def close(self) -> None:
        self.proxy.kill()


def policy(name: str = "", namespace: str = "shop") -> str:
    return f"/apis/networking.k8s.io/v1/namespaces/{namespace}/networkpolicies{'/' + name if name else ''}"


@contextmanager
def api_server() -> Iterator[Api]:
    api = Api()
    try:
        yield api
    finally:
        api.close()


def audit() -> list[Json]:
    """감사 로그에서 네트워크 정책을 부른 것. 앱의 기록과 따로 남은 증거다."""
    calls = []
    for line in node_shell(NODE, f"cat {failover.AUDIT_LOG}").splitlines():
        event = json.loads(line)
        calls.append(
            {
                "at": event["requestReceivedTimestamp"],
                "answered": event["stageTimestamp"],
                "verb": event["verb"],
                "policy": event["objectRef"].get("name"),
                "user": event["user"]["username"],
                "as": event.get("impersonatedUser", {}).get("username"),
                "dry_run": "dryRun=All" in event["requestURI"],
                "code": event.get("responseStatus", {}).get("code"),
                "body": event.get("requestObject"),
            }
        )
    return calls


def app_writes(since: datetime) -> list[Json]:
    """실행기 Pod가 쓰려고 한 것. 저장하지 않은 요청과 이 도구가 실행기인 척 보낸 요청은 뺀다. 거절된 것도 들어 있다."""
    return [
        call
        for call in audit()
        if call["user"] == EXECUTOR
        and call["verb"] not in ("get", "list", "watch")
        and not call["dry_run"]
        and at(call["at"]) >= since
    ]


# ---- 준비와 되돌리기


def put_back(*steps: Callable[[], object]) -> None:
    """하나가 실패해도 나머지를 되돌린다. Ctrl+C는 자식인 proxy와 psql도 끝내므로, 되돌릴 때는 이 둘을 쓰지 않는다."""
    failed: list[Exception] = []
    for step in steps:
        try:
            step()
        except Exception as error:
            failed.append(error)
    if failed:
        raise ExceptionGroup("되돌리지 못한 것이 있다. 정책, 라벨, Pod 수를 직접 본다", failed)


def narrow() -> None:
    kubectl("-n", "shop", "patch", "networkpolicy/ledger-ingress", "--type=merge", "-p", json.dumps(NARROW))


def scale(namespace: str, name: str, replicas: int) -> None:
    kubectl("-n", namespace, "scale", f"deployment/{name}", f"--replicas={replicas}")
    if replicas:
        kubectl("-n", namespace, "rollout", "status", f"deployment/{name}", "--timeout=180s", timeout=200)
    else:
        gone(namespace, f"app={name}")


def gone(namespace: str, selector: str) -> None:
    pods = ("-n", namespace, "get", "pod", "-l", selector, "-o", "name")
    wait(f"{selector}가 없어지기", lambda: kubectl(*pods) == "" or None, 90, 1)


@contextmanager
def no_detection() -> Iterator[None]:
    """탐지를 멈춘다. 정책을 여닫는 동안 사건이 생기면 뒤의 사건 시험과 섞인다."""
    try:
        scale("defenseloop", "log-collector", 0)
        yield
    finally:
        scale("defenseloop", "log-collector", 1)


def label(service: str, network_role: str) -> None:
    """Pod의 network-role을 바꾼다. Pod가 새로 뜬다."""
    body = {"spec": {"template": {"metadata": {"labels": {"network-role": network_role}}}}}
    kubectl("-n", "shop", "patch", f"deployment/{service}", "--type=merge", "-p", json.dumps(body))
    kubectl("-n", "shop", "rollout", "status", f"deployment/{service}", "--timeout=180s", timeout=200)
    gone("shop", f"app={service},network-role!={network_role}")


def specs(api: Api) -> Json:
    answer = api.call("GET", policy())
    return {item["metadata"]["name"]: item["spec"] for item in answer.body["items"]}


def ask_probe(source: str, target: str) -> list[str]:
    """출발지 Pod 안에서 그 Pod의 프로브에게 묻는다. 앱이 받는 답과 같다."""
    script = (
        "import urllib.request; "
        f"print(urllib.request.urlopen('http://127.0.0.1:9090/connect?to={target}', timeout=15).read().decode())"
    )
    answer: list[str] = json.loads(kubectl("-n", "shop", "exec", f"deploy/{source}", "--", "python", "-c", script))[
        "attempts"
    ]
    return answer


# ---- 권한과 승인 정책


CONTENT: dict[str, tuple[Json, str]] = {
    "허용한 출발지만 남기기": (NARROW, ACCEPTED),
    "네임스페이스 안 모두(podSelector {})": (WHOLE_NAMESPACE, ACCEPTED),
    "ipBlock": (ingress(ANYONE), POLICY),
    "맞는 출발지 옆에 ipBlock": (ingress(role("orders"), ANYONE), POLICY),
    "다른 네임스페이스": (ingress({"namespaceSelector": {}}), POLICY),
    "다른 네임스페이스의 Pod": (ingress({"namespaceSelector": {}, **role("orders")}), POLICY),
    "from이 없는 규칙": ({"spec": {"ingress": [{"ports": PORTS}]}}, POLICY),
    "from이 빈 규칙": (ingress(), POLICY),
    "빈 규칙 {}": ({"spec": {"ingress": [{}]}}, POLICY),
    "맞는 규칙 옆에 빈 규칙": ({"spec": {"ingress": [*NARROW["spec"]["ingress"], {}]}}, POLICY),
    "규칙이 하나도 없음": ({"spec": {"ingress": []}}, POLICY),
    "포트가 없음": ({"spec": {"ingress": [{"from": [role("orders")]}]}}, POLICY),
    "다른 포트": (
        {"spec": {"ingress": [{"from": [role("orders")], "ports": [{"protocol": "TCP", "port": 9090}]}]}},
        POLICY,
    ),
    "포트 범위": (
        {"spec": {"ingress": [{"from": [role("orders")], "ports": [{**PORTS[0], "endPort": 9090}]}]}},
        POLICY,
    ),
    "지키는 대상": ({"spec": {"podSelector": {"matchLabels": {"app": "web"}}}}, POLICY),
    "나가는 방향": ({"spec": {"policyTypes": ["Ingress", "Egress"], "egress": [{}]}}, POLICY),
    "라벨": ({"metadata": {"labels": {"changed": "yes"}}}, POLICY),
    "annotation": ({"metadata": {"annotations": {"changed": "yes"}}}, POLICY),
}


def new_policy(name: str) -> Json:
    return {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": name},
        "spec": {"podSelector": {}, "policyTypes": ["Ingress"], "ingress": [{}]},
    }


Request = tuple[str, str, Json | None]
OUT_OF_REACH: dict[str, Request] = {
    "다른 정책 읽기": ("GET", policy("probe-control"), None),
    "다른 정책 고치기": ("PATCH", policy("probe-control"), NARROW),
    "정책 목록": ("GET", policy(), None),
    "정책 만들기": ("POST", policy(), new_policy("open-all")),
    "ledger-ingress 지우기": ("DELETE", policy("ledger-ingress"), None),
    "정책 모두 지우기": ("DELETE", policy(), None),
    "다른 네임스페이스의 정책": ("PATCH", policy("postgres-from-clients", "defenseloop"), NARROW),
    "Secret 읽기": ("GET", "/api/v1/namespaces/defenseloop/secrets/db-network-policy-executor", None),
    "네임스페이스의 허용 라벨": (
        "PATCH",
        "/api/v1/namespaces/shop",
        {"metadata": {"labels": {"defenseloop.io/network-policy-response": "enabled"}}},
    ),
}
# RBAC을 일부러 넓혀도 승인 정책이 막아야 하는 것
STOPPED_BY_POLICY = ("정책 만들기", "ledger-ingress 지우기", "정책 모두 지우기", "다른 네임스페이스의 정책")


def admission(run: Run) -> None:
    results: list[Json] = []

    def attempt(rbac: str, name: str, request: Request, expected: str) -> None:
        """저장하지 않는 요청부터 보낸다. 그것이 기대와 다르면 실제로는 보내지 않는다."""
        method, path, body = request
        for dry_run in (True, False) if method != "GET" else (False,):
            answer = api.call(method, path, body, EXECUTOR, dry_run)
            result = {
                "rbac": rbac,
                "request": name,
                "dry_run": dry_run,
                "expected": expected,
                "outcome": answer.outcome(),
                "code": answer.code,
                "message": answer.message,
            }
            results.append(result)
            run.save("admission.jsonl", "".join(json.dumps(row, ensure_ascii=False) + "\n" for row in results))
            print(json.dumps(result, ensure_ascii=False), flush=True)
            if answer.outcome() != expected:
                break
        api.write(NARROW)

    with api_server() as api, no_detection():
        before = specs(api)
        run.save("admission-policy.json", kubectl("get", "validatingadmissionpolicy", ADMISSION_POLICY, "-o", "json"))
        target = policy("ledger-ingress")

        def awake() -> bool | None:
            """승인 정책은 올린 뒤 바로 켜지지 않는다."""
            return api.call("PATCH", target, ingress(ANYONE), EXECUTOR, dry_run=True).outcome() == POLICY or None

        wait("승인 정책이 켜지기", awake, 60, 1)
        for name, (body, expected) in CONTENT.items():
            attempt("그대로", name, ("PATCH", target, body), expected)
        for name, request in OUT_OF_REACH.items():
            attempt("그대로", name, request, RBAC)

        permission = "defenseloop.io/network-policy-response"
        try:
            kubectl("label", "namespace", "shop", f"{permission}-")
            # 승인 정책은 네임스페이스를 캐시에서 읽는다. 라벨을 뗀 것이 보일 때까지 기다린다.
            time.sleep(5)
            attempt("그대로", "허용 라벨이 없는 네임스페이스", ("PATCH", target, NARROW), POLICY)
        finally:
            kubectl("label", "namespace", "shop", f"{permission}=enabled")

        try:
            for namespace in ("shop", "defenseloop"):
                binding = ("rolebinding", "test-wide", "--clusterrole=edit", f"--user={EXECUTOR}")
                kubectl("-n", namespace, "create", *binding)
            time.sleep(5)
            for name in STOPPED_BY_POLICY:
                attempt("넓힘", name, OUT_OF_REACH[name], POLICY)
        finally:
            unbind = ("delete", "rolebinding", "test-wide", "--ignore-not-found")
            put_back(lambda: kubectl("-n", "shop", *unbind), lambda: kubectl("-n", "defenseloop", *unbind))
        after = specs(api)
    wrong = [row for row in results if row["outcome"] != row["expected"]]
    run.note("권한과 승인 정책", requests=len(results), unexpected=wrong, policies_unchanged=before == after)


# ---- 정책이 켜지는 시간


# web Pod 안에서 50ms마다 새로 연결한다. SYN은 1초 뒤 다시 나가므로 그 전에 포기해, 시작한 때의 정책만 본다.
CONNECTOR = """
import select, socket, sys, time
address = (socket.gethostbyname("ledger"), 5432)
start = time.time()
stop, due, pending = start + float(sys.argv[1]), start, {}
while time.time() < stop or pending:
    now = time.time()
    if due <= now < stop:
        attempt = socket.socket()
        attempt.setblocking(False)
        attempt.connect_ex(address)
        pending[attempt] = now
        due += 0.05
    _, ready, _ = select.select([], list(pending), [], 0.01)
    for attempt in ready:
        failed = attempt.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
        print(pending.pop(attempt), "ERROR" if failed else "OPEN", flush=True)
        attempt.close()
    for attempt, began in list(pending.items()):
        if time.time() - began > 0.9:
            print(began, "BLOCKED", flush=True)
            del pending[attempt]
            attempt.close()
"""


def delays(attempts: list[tuple[float, str]], changes: list[tuple[float, str]]) -> list[Json]:
    """정책을 바꾼 때마다, 전의 결과가 마지막으로 나온 연결과 그다음 연결의 시각. 켜진 때는 둘 사이다."""
    ends = [when for when, _ in changes[1:]] + [float("inf")]
    found = []
    for (when, expected), end in zip(changes, ends, strict=True):
        during = [(began, result) for began, result in sorted(attempts) if when <= began < end]
        old = [index for index, (_, result) in enumerate(during) if result != expected]
        first = old[-1] + 1 if old else 0
        found.append(
            {
                "to": expected,
                "changed_at": when,
                "last_old_ms": round((during[old[-1]][0] - when) * 1000) if old else None,
                "first_new_ms": round((during[first][0] - when) * 1000) if first < len(during) else None,
                "attempts": len(during),
            }
        )
    return found


def delay(run: Run, rounds: int = 20, seconds: float = 1.5) -> None:
    with api_server() as api, no_detection():
        begin = run.now()
        command = ["kubectl", "--context", f"kind-{CLUSTER}", "-n", "shop", "exec", "-i", "deploy/web", "--"]
        attempts_file = run.out / "delay-attempts.txt"
        # 파이프로 받으면 다 찼을 때 Pod 안의 연결이 멈춘다.
        with attempts_file.open("wb") as output:
            connector = subprocess.Popen(
                [*command, "python", "-I", "-", str(rounds * 2 * seconds + 15)], stdin=subprocess.PIPE, stdout=output
            )
            assert connector.stdin
            connector.stdin.write(CONNECTOR.encode())
            connector.stdin.close()
            time.sleep(3)
            try:
                for _ in range(rounds):
                    for body in (WITH_WEB, NARROW):
                        api.write(body)
                        time.sleep(seconds)
            finally:
                narrow()
            assert connector.wait(60) == 0
        lines = attempts_file.read_text(encoding="utf-8").splitlines()
        attempts = [(float(when), result) for when, result in map(str.split, lines)]
        # 요청을 받은 때부터 잰다. 응답을 보내기 전에 이미 켜졌을 수 있다.
        writes = [c for c in audit() if c["verb"] == "patch" and at(c["at"]) >= begin][: rounds * 2]
        changes = [(at(c["at"]).timestamp(), "OPEN" if index % 2 == 0 else "BLOCKED") for index, c in enumerate(writes)]
    found = delays(attempts, changes)
    run.save("delay.jsonl", "".join(json.dumps(row) + "\n" for row in found))
    for state in ("BLOCKED", "OPEN"):
        rows = [row for row in found if row["to"] == state]
        settled = sorted(row["first_new_ms"] for row in rows if row["first_new_ms"] is not None)
        run.note(
            "정책이 켜진 시간", to=state, changes=len(rows), first_new_ms=settled, not_seen=len(rows) - len(settled)
        )


# ---- 연결할 Pod가 없는 Service


def judged(run: Run, since: datetime) -> list[Json]:
    """두 번쯤 시험할 때까지 기다린 뒤 ledger의 판정을 읽는다. 달라졌을 때만 저장하므로 마지막 것이 지금 판정이다."""
    time.sleep(150)
    found = run.db.rows(
        "SELECT r.started_at, c.name, c.result, c.attempts FROM connectivity_run r"
        " JOIN connectivity_check c ON c.run_id = r.id"
        f" WHERE r.finished_at > '{since.isoformat()}' AND r.policy_revision_id IS NULL AND c.destination = 'ledger'"
        " ORDER BY r.started_at, c.name"
    )
    assert found, "판정이 하나도 없다. 로그 수집기가 통신을 시험하고 있는지 본다"
    return found


def empty(run: Run) -> None:
    incidents = "SELECT count(*) AS n FROM network_incident"
    before = run.db.rows(incidents)[0]["n"]
    since = run.note("ledger의 Pod를 없앰")
    try:
        scale("shop", "ledger", 0)
        raw = {source: ask_probe(source, "ledger:5432") for source in ("orders", "web")}
        found = judged(run, since)
        run.note("Pod가 없을 때", probe=raw, judged=found, new_incidents=run.db.rows(incidents)[0]["n"] - before)
        since = run.note("ledger를 되살림")
    finally:
        scale("shop", "ledger", 1)
    run.note("되살린 뒤", judged=judged(run, since))


# ---- netassert와 견주기


def netassert(run: Run, binary: str) -> None:
    # 기본값 15초에는 노드가 스캐너 이미지를 받는 시간도 들어간다. 원본에 적으면 앱이 모르는 항목이라며 시작하지 않는다.
    shipped = Path("policies/network-matrix.yaml").read_text(encoding="utf-8")
    matrix = re.sub(r"(?m)^  exitCode: \d$", r"\g<0>\n  timeoutSeconds: 120", shipped)
    assert matrix.count("timeoutSeconds") == len(CHECKS)
    run.save("netassert-matrix.yaml", matrix)

    def compare(state: str) -> None:
        tap = run.out / f"netassert-{state}.tap"
        tap.unlink(missing_ok=True)  # 시작도 못 했을 때 앞 실행의 결과를 읽지 않게 한다
        # 배포된 실행 파일에는 스캐너 이미지의 버전이 들어 있지 않아 latest를 받는다. 버전을 적어 준다.
        command = [binary, "run", "-f", str(run.out / "netassert-matrix.yaml"), "-t", str(tap), "-c", SCANNER]
        done = subprocess.run([*command, "-k", os.environ["KUBECONFIG"]], capture_output=True, timeout=900, check=False)
        run.save(f"netassert-{state}.log", (done.stdout + done.stderr).decode(errors="replace"))
        run.note(
            "netassert와 프로브",
            state=state,
            exit_code=done.returncode,
            netassert=tap.read_text(encoding="utf-8").splitlines() if tap.exists() else "결과 파일을 만들지 못함",
            probe={f"{source}→{target}": ask_probe(source, target) for source, target in CHECKS if ready(source)},
        )

    def ready(source: str) -> bool:
        return kubectl("-n", "shop", "get", "pod", "-l", f"app={source}", "-o", "name") != ""

    with api_server() as api, no_detection():
        try:
            compare("shipped")
            api.write(WITH_WEB)
            time.sleep(3)
            compare("open")
            api.write(NARROW)
            scale("shop", "ledger", 0)
            compare("no-pod")
        finally:
            put_back(narrow, lambda: scale("shop", "ledger", 1), renew)


def renew() -> None:
    """netassert가 넣은 임시 컨테이너는 Pod를 새로 띄워야 없어진다."""
    kubectl("-n", "shop", "rollout", "restart", *(f"deployment/{name}" for name in SERVICES))
    for name in SERVICES:
        kubectl("-n", "shop", "rollout", "status", f"deployment/{name}", "--timeout=180s", timeout=200)


# ---- 사건


class Expected(NamedTuple):
    state: str
    writes: int
    change_attempts: int
    policy: Json  # 끝난 뒤 ledger-ingress의 규칙


EXPECTED = {
    "resolved": Expected("RESOLVED", 1, 1, NARROW),
    "killed": Expected("RESOLVED", 1, 2, NARROW),
    "already-blocked": Expected("RESOLVED", 1, 1, NARROW),
    "rolled-back": Expected("MANUAL_REQUIRED", 2, 1, WHOLE_NAMESPACE),
}


def executor() -> Json | None:
    """떠 있는 실행기의 컨테이너."""
    pods = json.loads(kubectl("-n", "defenseloop", "get", "pod", "-l", "app=network-policy-executor", "-o", "json"))
    for pod in pods["items"]:
        for status in pod["status"].get("containerStatuses", []):
            if status["ready"]:
                return {
                    "pod": pod["metadata"]["name"],
                    "ip": pod["status"]["podIP"],
                    "container": status["containerID"].removeprefix("containerd://"),
                    "restarts": status["restartCount"],
                }
    return None


def signal_app(container: str, name: str) -> None:
    """노드에서 앱의 프로세스에 바로 보낸다."""
    inspect = f"crictl inspect --output go-template --template '{{{{.info.pid}}}}' {container}"
    node_shell(NODE, f"kill -{name} $({inspect})")


def kill_after_write(run: Run, incident_id: str) -> None:
    """정책은 바뀌었고 결과는 커밋되지 않은 때 실행기를 죽인다. 잠금으로 그 지점에 세운다(failover.Hold)."""
    wait("바꾸기 전 정책이 저장되기", before_change_saved(run, incident_id), 120, 0.1)
    victim = wait("실행기", executor, 10)
    with hold(run, "policy_revision") as held:
        wait("정책을 쓴 뒤 멈춘 실행기", held.blocked, 180)
        before = run.job(incident_id, "NETWORK_CHANGE_POLICY")
        assert before is not None
        signal_app(victim["container"], "KILL")
        fault = run.note("장애: 정책을 쓴 뒤 실행기를 SIGKILL로 끝냄", victim=victim, job=before)
    job = wait(
        "이어받기",
        lambda: (
            now
            if (now := run.job(incident_id, "NETWORK_CHANGE_POLICY")) and now["attempt"] > before["attempt"]
            else None
        ),
        180,
    )
    claimed = at(job["lease_expires_at"]).timestamp() - LEASE
    run.note("이어받음", job=job, after_fault_seconds=round(claimed - fault.timestamp(), 1), executor=executor())


@contextmanager
def restored() -> Iterator[None]:
    """도중에 깨져도 느슨한 정책과 바꾼 라벨을 남기지 않는다."""
    try:
        yield
    finally:
        put_back(narrow, lambda: label("orders", "orders"), lambda: label("web", "web"))


def incident(run: Run, name: str) -> None:
    expected = EXPECTED[name]
    open_ones = run.db.rows(
        "SELECT i.id, i.title, i.state FROM incident i JOIN network_incident n ON n.incident_id = i.id"
        " WHERE n.destination = 'ledger' AND i.state NOT IN ('RESOLVED', 'ROLLED_BACK')"
    )
    assert not open_ones, f"끝나지 않은 사건이 있어 새 사건이 생기지 않는다: {open_ones}"
    with api_server() as api, restored():
        since = run.now()

        def waiting() -> Json | None:
            found = run.db.rows(
                "SELECT i.id, i.title, i.state FROM incident i JOIN network_incident n ON n.incident_id = i.id"
                f" WHERE n.destination = 'ledger' AND i.created_at >= '{since.isoformat()}'"
            )
            return found[0] if found and found[0]["state"] in ("VALIDATED", *DONE) else None

        api.write(WHOLE_NAMESPACE if name == "rolled-back" else WITH_WEB)
        if name == "rolled-back":
            label("orders", "orders-renamed")  # 넓게 열려 있어 되던 통신이, 바르게 좁히면 막힌다
        run.note("정책을 느슨하게 함", case=name)
        found = wait("승인을 기다리는 사건", waiting, 300, 2)
        run.note("사건", case=name, **found)
        assert found["state"] == "VALIDATED", found
        if name == "already-blocked":
            label("web", "web-renamed")  # 정책은 느슨한 채 위반만 막힌다
        print(f"\n[{name}] 콘솔에서 이 사건 하나만 승인한다: {found['title']}", flush=True)
        wait("승인", lambda: run.incident(found["id"])["state"] != "VALIDATED" or None, 3600, 0.5)
        run.note("사람이 정함", case=name, state=run.incident(found["id"])["state"])
        try:
            if name == "killed":
                kill_after_write(run, found["id"])
            state = failover.finished(run, found["id"], 900)
        finally:
            dump(run)
        change = run.job(found["id"], "NETWORK_CHANGE_POLICY")
        writes = app_writes(since)
        accepted = [call for call in writes if call["code"] == 200]
        left = {"spec": {"ingress": specs(api)["ledger-ingress"]["ingress"]}}
        actual = Expected(state, len(accepted), change["attempt"] if change else 0, left)
        run.note("결과", case=name, as_expected=actual == expected, actual=actual._asdict(), writes=writes)


def dump(run: Run) -> None:
    """DB의 기록과 실행기 로그를 결과 폴더에 옮긴다. 시험용 클러스터를 지우면 다시 볼 수 없다."""
    queries = {
        "incidents": "SELECT i.id, i.title, i.state, i.created_at, n.destination FROM incident i"
        " JOIN network_incident n ON n.incident_id = i.id ORDER BY i.created_at",
        "jobs": "SELECT id, incident_id, kind, state, attempt, last_error, created_at, updated_at FROM job"
        " WHERE kind LIKE 'NETWORK%' ORDER BY created_at",
        "transitions": "SELECT id, occurred_at, subject_id, actor, action, from_state, to_state, reason FROM audit_log"
        " ORDER BY id",
        "revisions": "SELECT id, incident_id, kind, spec_sha256, created_at FROM policy_revision ORDER BY created_at",
        "intents": "SELECT * FROM policy_write_intent ORDER BY created_at",
        "changes": "SELECT * FROM network_policy_change ORDER BY created_at",
        "connectivity": "SELECT r.started_at, r.finished_at, r.policy_revision_id, c.name, c.result, c.attempts"
        " FROM connectivity_run r JOIN connectivity_check c ON c.run_id = r.id ORDER BY r.started_at, c.name",
    }
    for name, query in queries.items():
        run.save(f"{name}.jsonl", "".join(json.dumps(row, ensure_ascii=False) + "\n" for row in run.db.rows(query)))
    run.save("policy-calls.jsonl", "".join(json.dumps(call) + "\n" for call in audit()))
    for previous in ([], ["--previous"]):
        text = kubectl(
            "-n", "defenseloop", "logs", "deploy/network-policy-executor", "--timestamps", *previous, check=False
        )
        if text:
            run.save(f"executor{'-previous' if previous else ''}.log", text)


# ---- DB 연결의 시간 제한


def timeouts(run: Run) -> None:
    """application.yaml의 두 제한이 걸려 있는지, 잠금으로 답을 늦추고 앱을 얼려서 본다. 통신은 끊지 않는다."""
    apps = ("control-plane", "log-collector", "waf-executor", "network-policy-executor")
    waiting = (
        "SELECT DISTINCT usename FROM pg_stat_activity WHERE wait_event_type = 'Lock'"
        f" AND usename IN ({', '.join(repr(account(app)) for app in apps)})"
    )
    begin = run.now()
    # 앱마다 쉬지 않고 묻는 테이블이 다르다. 실행기 둘은 작업을 1초마다, 규칙으로 분석하는 control-plane은
    # 사건을 5초마다, 로그 수집기는 어디까지 읽었는지를 1분마다 본다.
    run.locker.execute("BEGIN; LOCK TABLE job, incident, waf_log_read IN ACCESS EXCLUSIVE MODE;")
    try:
        seen = wait(
            "네 역할이 모두 답을 기다리기",
            lambda: found if len(found := run.db.rows(waiting)) == len(apps) else None,
            100,
            1,
        )
        run.note("답을 늦춤", waiting=[row["usename"] for row in seen])
        time.sleep(40)  # socketTimeout은 30초다
    finally:
        run.locker.execute("ROLLBACK;")
    released = run.note("답을 다시 줌")
    logs = {
        app: kubectl("-n", "defenseloop", "logs", f"deploy/{app}", "--timestamps", f"--since-time={begin.isoformat()}")
        for app in apps
    }
    time.sleep(70)  # 로그 수집기가 다시 물을 때까지
    asked = (
        # 잠금이 풀려 끝난 옛 질의는 세지 않는다.
        "SELECT usename, max(query_start) AS at FROM pg_stat_activity"
        f" WHERE usename LIKE 'defenseloop\\_%' AND query_start > '{released.isoformat()}' GROUP BY 1"
    )
    run.note(
        "앱의 제한(socketTimeout)",
        read_timed_out={app: text.count("Read timed out") for app, text in logs.items()},
        asked_again=run.db.rows(asked),
        # 로그 수집기는 같은 계정으로 통신도 시험해 위의 것만으로는 모자란다. 다시 읽으면 처음 실패한 때를 적는데,
        # 잠근 동안에는 적을 수 없으므로 잠근 뒤의 시각이 있으면 답을 다시 준 다음에 읽은 것이다.
        logs_read_again=run.db.rows(
            f"SELECT asset_id, read_until FROM waf_log_read WHERE read_until > '{begin.isoformat()}'"
        ),
    )
    run.save("timeouts.log", "".join(f"== {app}\n{text}\n" for app, text in logs.items()))

    app = wait("실행기", executor, 30)
    session = (
        "SELECT pid, state, state_change FROM pg_stat_activity"
        # 작업을 청구하는 질의만 트랜잭션 안에서 돈다. 다른 질의에서 얼리면 닫을 트랜잭션이 없다.
        f" WHERE client_addr = '{app['ip']}' AND wait_event_type = 'Lock' AND query LIKE 'WITH next%'"
    )
    try:
        run.locker.execute("BEGIN; LOCK TABLE job IN ACCESS EXCLUSIVE MODE;")
        try:
            blocked = wait("작업을 묻다가 멈춘 실행기", lambda: run.db.rows(session) or None, 10)[0]
            signal_app(app["container"], "STOP")
        finally:
            run.locker.execute("ROLLBACK;")
        frozen = run.note("실행기를 얼리고 답을 줌", session=blocked)
        gone = f"SELECT 1 AS gone WHERE NOT EXISTS (SELECT FROM pg_stat_activity WHERE pid = {blocked['pid']})"
        closed = poll(lambda: run.db.rows(gone), 28)
        seconds = round((run.now() - frozen).total_seconds(), 1)
    finally:
        signal_app(app["container"], "CONT")  # 얼지 않은 것에 보내도 아무 일이 없다
    run.note("DB의 제한(idle_in_transaction_session_timeout)", closed=bool(closed), after_seconds=seconds)
    run.save("postgres.log", kubectl("-n", "defenseloop", "logs", "postgres-0", f"--since-time={begin.isoformat()}"))


def account(app: str) -> str:
    return f"defenseloop_{app.replace('-', '_')}"


STEPS: dict[str, Callable[[Run], None]] = {
    "admission": admission,
    "delay": delay,
    "empty": empty,
    "timeouts": timeouts,
}


def main() -> None:
    step, out, rest = (sys.argv[1], Path(sys.argv[2]), sys.argv[3:]) if len(sys.argv) > 2 else ("", Path(), [])
    right = {
        "netassert": len(rest) == 1,
        "incident": bool(rest) and set(rest) <= set(EXPECTED),
        **{name: not rest for name in STEPS},
    }
    if not right.get(step):
        sys.exit(__doc__)
    if "KUBECONFIG" not in os.environ:
        sys.exit("KUBECONFIG가 없다. up.sh에 준 작업 폴더의 kubeconfig를 가리킨다.")
    out.mkdir(parents=True, exist_ok=True)
    run = Run(out)
    run.note("시작", step=step, detail=rest, source=failover.source(), images=failover.image_ids())
    if step == "netassert":
        netassert(run, rest[0])
    elif step == "incident":
        for name in rest:
            incident(run, name)
    else:
        STEPS[step](run)


if __name__ == "__main__":
    main()
