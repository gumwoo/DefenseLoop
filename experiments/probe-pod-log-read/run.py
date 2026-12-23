"""Pod 로그를 받으면서 저장할 때와 다 받은 뒤 저장할 때를 견준다(docs/troubleshooting/TS-004).

control-plane을 두 가지로 빌드해 차례로 띄우고, 같은 로그를 읽힌다.
- before: FIXED 커밋에서 CorazaPodLogs만 OLD 커밋의 것으로 되돌린 코드(받으면서 저장)
- after: FIXED 커밋 그대로(다 받은 뒤 저장)

Kubernetes API는 이 스크립트가 흉내 낸다. Pod 로그를 물으면 언제나 같은 로그를 준다. PostgreSQL은 Docker로 띄운다.
로그는 실제 Coraza 감사 로그 한 줄(audit-lines.jsonl의 첫 줄)을 ID와 시각만 바꿔 10MiB까지 되풀이하고,
맨 끝에 공격 한 줄(둘째 줄)을 둔 것이다.

git, Docker, openssl, JDK 21이 있으면 된다. PATH의 java가 21이 아니면 환경 변수 JAVA21에 실행 파일 경로를 넣는다.
저장소 루트에서 실행:
  python experiments/probe-pod-log-read/run.py experiments/probe-pod-log-read/results
"""

import base64
import http.server
import json
import os
import platform
import re
import secrets
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
FIXED, OLD = "921eb95", "22875f1"
SOURCE = "services/control-plane/src/main/java/io/github/gumwoo/defenseloop/waflog/CorazaPodLogs.java"
PG = "dl-exp-podlog-pg"
PG_IMAGE = "pgvector/pgvector:0.8.6-pg17@sha256:cf134a767f474095eeba57e0117be8e568e011a63f33fbf252f14c9b760f8e6f"
LOG_BYTES = 10 * 1024 * 1024  # kubelet의 containerLogMaxSize 기본값
INTERVAL_SECONDS = 1  # 기본은 1분. 여러 번 읽는 것을 빨리 보려고 줄였다
JAVA = os.environ.get("JAVA21", "java")
READS = {"before": 10, "after": 2}


def run(*args: str, cwd: Path = ROOT) -> str:
    return subprocess.run(args, cwd=cwd, check=True, capture_output=True, encoding="utf-8").stdout.strip()


def build(variant: str, work: Path) -> Path:
    source = work / variant
    source.mkdir()
    archive = work / f"{variant}.tar"
    run("git", "archive", "-o", str(archive), FIXED)
    shutil.unpack_archive(archive, source, filter="data")
    if variant == "before":
        (source / SOURCE).write_text(run("git", "show", f"{OLD}:{SOURCE}") + "\n", encoding="utf-8", newline="\n")
    project = source / "services/control-plane"
    gradlew = project / ("gradlew.bat" if os.name == "nt" else "gradlew")
    run(str(gradlew), "bootJar", "-q", cwd=project)
    return next(p for p in (project / "build/libs").glob("*.jar") if not p.name.endswith("-plain.jar"))


def pod_log() -> tuple[bytes, int]:
    ordinary, attack = (HERE / "audit-lines.jsonl").read_text(encoding="utf-8").splitlines()
    start = time.time_ns()

    def line(template: str, number: int) -> str:
        transaction = json.loads(template)["transaction"]
        return template.replace(transaction["id"], uuid.uuid4().hex[:16]).replace(
            str(transaction["unix_timestamp"]), str(start + number * 1000)
        )

    lines: list[str] = []
    size = 0
    while size < LOG_BYTES:
        lines.append(line(ordinary, len(lines)))
        size += len(lines[-1].encode()) + 1
    lines.append(line(attack, len(lines)))
    return ("\n".join(lines) + "\n").encode(), len(lines)


class Api(http.server.ThreadingHTTPServer):
    """Kubernetes API 가운데 Pod 목록과 Pod 로그만 답한다."""

    def __init__(self, body: bytes, cert: Path, key: Path) -> None:
        super().__init__(("127.0.0.1", 0), Handler)
        self.body = body
        self.reads: list[dict[str, Any]] = []
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(cert, key)
        self.socket = context.wrap_socket(self.socket, server_side=True)


class Handler(http.server.BaseHTTPRequestHandler):
    server: Api

    def log_message(self, format: str, *args: object) -> None:
        pass

    def reply(self, body: bytes) -> None:
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        url = urlparse(self.path)
        if url.path.endswith("/log"):
            read: dict[str, Any] = {
                "startedAt": time.monotonic(),
                "sinceSeconds": int(parse_qs(url.query)["sinceSeconds"][0]),
            }
            self.server.reads.append(read)
            try:
                self.reply(self.server.body)
                read["sent"] = "all"
            except OSError as e:
                read["sent"] = f"closed by client: {type(e).__name__}"
            read["seconds"] = round(time.monotonic() - read["startedAt"], 1)
        else:
            pod = {"metadata": {"name": "coraza-0"}, "status": {"phase": "Running"}}
            self.reply(json.dumps({"items": [pod]}).encode())


def query(sql: str) -> list[str]:
    return run("docker", "exec", PG, "psql", "-U", "postgres", "-Atc", sql).split("|")


def measure(variant: str, jar: Path, work: Path, results: Path) -> None:
    body, line_count = pod_log()
    cert, key = work / "cert.pem", work / "key.pem"
    api = Api(body, cert, key)
    threading.Thread(target=api.serve_forever, daemon=True).start()
    run("docker", "run", "-d", "--rm", "--name", PG, "-e", "POSTGRES_HOST_AUTH_METHOD=trust",
        "-p", "127.0.0.1:0:5432", PG_IMAGE)  # fmt: skip
    app_log = work / f"{variant}.log"
    app = None
    try:
        while subprocess.run(["docker", "exec", PG, "pg_isready", "-h", "127.0.0.1"], capture_output=True).returncode:
            time.sleep(0.5)
        port = run("docker", "port", PG, "5432/tcp").rsplit(":", 1)[1]
        env = {
            **os.environ,
            "DB_URL": f"jdbc:postgresql://127.0.0.1:{port}/postgres",
            "DB_USERNAME": "postgres",
            "CONSOLE_OPERATOR_PASSWORD_HASH": secrets.token_hex(48),  # 형식만 맞춘 값. 로그인하지 않는다
            "CONSOLE_AUDITOR_PASSWORD_HASH": secrets.token_hex(48),
            "DEFENSELOOP_DETECTION_ENABLED": "true",
            "CORAZA_KUBERNETES_URL": f"https://127.0.0.1:{api.server_address[1]}",
            "CORAZA_KUBERNETES_CA": base64.b64encode(cert.read_bytes()).decode(),
            "CORAZA_TOKEN": "probe",
            "CORAZA_LOG_TOKEN": "probe",
            "CORAZA_WAF_URL": "http://127.0.0.1:9",
        }
        with app_log.open("w", encoding="utf-8") as out:
            app = subprocess.Popen(
                [JAVA, "-Dstdout.encoding=UTF-8", "-jar", str(jar), "--spring.profiles.active=local,kind",
                 "--server.address=127.0.0.1", "--server.port=0",
                 f"--defenseloop.detection.interval={INTERVAL_SECONDS}s"],
                env=env, stdout=out, stderr=subprocess.STDOUT,
            )  # fmt: skip
        while not api.reads:
            if app.poll() is not None:
                raise RuntimeError(app_log.read_text(encoding="utf-8")[-3000:])
            time.sleep(0.1)
        zero = api.reads[0]["startedAt"]
        samples = []
        # 정한 횟수를 다 읽고, 다음 읽기가 시작되면(앞의 저장까지 끝났다) 멈춘다.
        while len(api.reads) <= READS[variant] and time.monotonic() - zero < 180:
            stored, attacks, moved = query(
                "SELECT count(*), count(*) FILTER (WHERE query LIKE 'q=%OR%'),"
                " (SELECT read_until > started_at FROM waf_log_read) FROM waf_event"
            )
            samples.append({
                "seconds": round(time.monotonic() - zero, 1), "read": len(api.reads), "storedLines": int(stored),
                "lastLineStored": attacks == "1", "readUntilMoved": moved == "t",
            })  # fmt: skip
            time.sleep(0.5)
    finally:
        if app is not None:
            app.kill()
            app.wait()
        api.shutdown()
        subprocess.run(["docker", "rm", "-f", PG], capture_output=True)
    reads = []
    for number, read in enumerate(api.reads[: READS[variant]], start=1):
        last = [s for s in samples if s["read"] == number][-1]
        reads.append({
            "startedAtSeconds": round(read["startedAt"] - zero, 1), "sinceSeconds": read["sinceSeconds"],
            "sent": read["sent"], "sentSeconds": read["seconds"], "storedLinesAfter": last["storedLines"],
            "lastLineStored": last["lastLineStored"],
        })  # fmt: skip
    result = {
        "variant": variant, "logBytes": len(body), "logLines": line_count,
        "firstSecondAllStored": next((s["seconds"] for s in samples if s["storedLines"] == line_count), None),
        "readUntilMoved": samples[-1]["readUntilMoved"], "reads": reads, "samples": samples,
    }  # fmt: skip
    (results / f"{variant}.json").write_text(
        json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    wanted = re.compile(r"WafLogWatch +: |^org\.springframework.*Exception|^Caused by")
    lines = [line for line in app_log.read_text(encoding="utf-8").splitlines() if wanted.search(line)]
    (results / f"{variant}-app.log").write_text("\n".join([*lines, ""]), encoding="utf-8", newline="\n")
    print(variant, json.dumps({k: v for k, v in result.items() if k != "samples"}, ensure_ascii=False), flush=True)


def main() -> None:
    results = Path(sys.argv[1]).resolve()
    results.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as temporary:
        work = Path(temporary)
        run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=127.0.0.1",
            "-addext", "subjectAltName=IP:127.0.0.1", "-keyout", "key.pem", "-out", "cert.pem", cwd=work)  # fmt: skip
        jars = {variant: build(variant, work) for variant in READS}
        for variant, jar in jars.items():
            measure(variant, jar, work, results)
    env = {
        "kind": "local-probe",
        "note": "한 PC에서 한 번 돌린 동작 확인. 성능 수치로 쓰지 않는다.",
        "date": datetime.now(UTC).date().isoformat(),
        "os": platform.platform(),
        "cpuThreads": os.cpu_count(),
        "docker": run("docker", "version", "--format", "{{.Server.Version}}"),
        "java": subprocess.run([JAVA, "-version"], capture_output=True, encoding="utf-8").stderr.splitlines()[0],
        "postgres": PG_IMAGE,
        "commits": {"after": FIXED, "before": f"{FIXED}, CorazaPodLogs.java만 {OLD}"},
        "readIntervalSeconds": INTERVAL_SECONDS,
    }
    (results / "env.json").write_text(
        json.dumps(env, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n"
    )


if __name__ == "__main__":
    main()
