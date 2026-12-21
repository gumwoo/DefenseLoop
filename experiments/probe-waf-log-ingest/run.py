"""WAF 로그 수집 설계(docs/design/waf-log-ingest.md)가 기대는 동작을 로컬 Docker로 다시 확인한다.

1. coraza-crs 이미지(로컬 오버레이와 같은 digest)를 감사 로그 기본값과 On + ABFHKZ로 각각 띄우고,
   Juice Shop 앞에서 같은 요청 7건을 보낸 뒤 Coraza 표준 출력을 남긴다.
2. On + ABFHKZ에서 헤더 이름 길이를 바꿔 가며 SQL 인젝션 요청을 보내, 응답 코드와 감사 로그 줄 크기를 잰다.
3. PostgreSQL(로컬 오버레이와 같은 digest)에서 btree 인덱스 행 크기 한도와 NUL 저장 실패를 확인한다.

Docker만 있으면 된다. 저장소 루트에서 실행:
  python experiments/probe-waf-log-ingest/run.py experiments/probe-waf-log-ingest/results
"""

import http.client
import json
import platform
import re
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
NETWORK = "dl-exp-waflog"
JUICE, CORAZA, PG = "dl-exp-waflog-juice", "dl-exp-waflog-coraza", "dl-exp-waflog-pg"
CORAZA_PORT, JUICE_PORT = 18090, 18091
HOST = "juice-shop.lab"  # 숫자 IP Host는 CRS 920350에 걸리므로 이름을 쓴다.
TEST_ID_HEADER = "X-DefenseLoop-Test-Id"

# (시험 ID, 메서드, 경로, JSON 본문)
REQUESTS: list[tuple[str, str, str, dict[str, str] | None]] = [
    ("benign-flow-001", "GET", "/rest/products/search?q=apple", None),
    ("benign-flow-002", "GET", "/rest/products/1/reviews", None),
    ("attack-sqli-001", "GET", "/rest/products/search?q=%27%20OR%201%3D1--", None),
    (
        "attack-xss-001",
        "POST",
        "/rest/user/login",
        {"email": "<script>alert(1)</script>", "password": "x"},
    ),
    ("hard-negative-001", "GET", "/rest/products/search?q=select", None),
    (
        "hard-negative-002",
        "POST",
        "/rest/user/login",
        {"email": "o'brien@example.com", "password": "pa--ss"},
    ),
    ("missing-001", "GET", "/rest/no-such-endpoint", None),
]
HEADER_NAME_LENGTHS = [1000, 12000, 16000, 24000]
SETTINGS: dict[str, dict[str, str]] = {
    "default": {},
    "on-abfhkz": {"CORAZA_AUDIT_ENGINE": "On", "CORAZA_AUDIT_LOG_PARTS": "ABFHKZ"},
}
PG_SQL = [
    "CREATE TABLE t (v text)",
    "CREATE INDEX t_v_idx ON t (v)",
    "INSERT INTO t VALUES (repeat('a', 3000))",
    "SELECT pg_column_size(v) AS stored_bytes FROM t",
    "SELECT setseed(0.42)",
    (
        "INSERT INTO t SELECT string_agg(substr('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789',"
        " floor(random() * 62)::int + 1, 1), '') FROM generate_series(1, 3000)"
    ),
    "SELECT convert_from('\\x6100'::bytea, 'UTF8')",
]


def image(manifest: str) -> str:
    text = (ROOT / manifest).read_text(encoding="utf-8")
    match = re.search(r"image: (\S+)", text)
    if match is None:
        sys.exit(f"{manifest}에 image가 없다.")
    return match.group(1)


def docker(*args: str, check: bool = True) -> str:
    proc = subprocess.run(
        ["docker", *args],
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if check and proc.returncode != 0:
        sys.exit(f"docker {args[0]} 실패: {proc.stderr.strip()}")
    return proc.stdout + proc.stderr


def send(
    port: int,
    method: str,
    path: str,
    headers: dict[str, str],
    body: dict[str, str] | None,
) -> int:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
    try:
        conn.putrequest(method, path, skip_host=True)
        conn.putheader("Host", HOST)
        for name, value in headers.items():
            conn.putheader(name, value)
        data = json.dumps(body).encode() if body is not None else None
        if data is not None:
            conn.putheader("Content-Type", "application/json")
            conn.putheader("Content-Length", str(len(data)))
        conn.endheaders(data)
        response = conn.getresponse()
        response.read()
        return response.status
    finally:
        conn.close()


def wait_ok(port: int, headers: dict[str, str], seconds: int) -> None:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            if send(port, "GET", "/rest/products/search?q=apple", headers, None) == 200:
                return
        except OSError:
            pass
        time.sleep(2)
    sys.exit(f"127.0.0.1:{port}가 {seconds}초 안에 200을 돌려주지 않았다.")


def audit_records(log: str) -> list[tuple[int, dict[str, object]]]:
    """(줄 바이트 수, 감사 로그 JSON). Caddy 로그와 시작 메시지는 뺀다."""
    out = []
    for line in log.splitlines():
        if not line.startswith("{"):
            continue
        record = json.loads(line)
        if "transaction" in record:
            out.append((len(line.encode("utf-8")), record))
    return out


def summarize(log: str) -> dict[str, dict[str, object]]:
    summary: dict[str, dict[str, object]] = {}
    for size, record in audit_records(log):
        tx = record["transaction"]
        assert isinstance(tx, dict)
        headers = tx["request"]["headers"]
        test_id = (headers.get(TEST_ID_HEADER.lower()) or ["(none)"])[0]
        summary[test_id] = {
            "isInterrupted": tx["is_interrupted"],
            "loggedResponseStatus": tx["response"]["status"],
            "ruleIds": [
                (m.get("data") or {}).get("id") for m in record.get("messages") or []
            ],
            "lineBytes": size,
            "longestHeaderName": max(len(name) for name in headers),
        }
    return summary


def run_coraza(
    name: str, env: dict[str, str], out: Path, coraza_image: str
) -> dict[str, object]:
    args = [
        "run",
        "-d",
        "--name",
        CORAZA,
        "--network",
        NETWORK,
        "--user",
        "1000:1000",
        "--cap-drop",
        "ALL",
    ]
    args += ["--cap-add", "NET_BIND_SERVICE", "-p", f"127.0.0.1:{CORAZA_PORT}:8080"]
    args += ["-e", f"BACKEND={JUICE}:3000", "-e", "PORT=8080"]
    for key, value in env.items():
        args += ["-e", f"{key}={value}"]
    docker(*args, coraza_image)
    try:
        wait_ok(CORAZA_PORT, {TEST_ID_HEADER: "warmup"}, 60)
        sent = {}
        for test_id, method, path, body in REQUESTS:
            sent[test_id] = send(
                CORAZA_PORT, method, path, {TEST_ID_HEADER: test_id}, body
            )
        header_names = {}
        if name == "on-abfhkz":
            for length in HEADER_NAME_LENGTHS:
                test_id = f"header-name-{length}"
                headers = {TEST_ID_HEADER: test_id, "X" * length: "v"}
                header_names[test_id] = send(
                    CORAZA_PORT, "GET", REQUESTS[2][2], headers, None
                )
        time.sleep(2)
        log = docker("logs", CORAZA)
    finally:
        docker("rm", "-f", CORAZA, check=False)
    (out / f"coraza-{name}.log").write_text(log, encoding="utf-8", newline="\n")
    logged = summarize(log)
    return {
        "env": env,
        "auditRecords": len(audit_records(log)),
        "requests": {
            tid: {"statusSent": code, "audit": logged.get(tid)}
            for tid, code in sent.items()
        },
        "headerNameLength": {
            tid: {"statusSent": code, "audit": logged.get(tid)}
            for tid, code in header_names.items()
        },
    }


def run_postgres(pg_image: str) -> str:
    docker("run", "-d", "--name", PG, "-e", "POSTGRES_PASSWORD=probe", pg_image)
    try:
        for _ in range(60):
            if "accepting connections" in docker(
                "exec", PG, "pg_isready", "-U", "postgres", check=False
            ):
                break
            time.sleep(1)
        time.sleep(2)  # 첫 기동의 초기화 뒤 재시작을 기다린다.
        lines = []
        for sql in PG_SQL:
            lines.append(f"=> {sql};")
            lines.append(
                docker(
                    "exec", PG, "psql", "-U", "postgres", "-c", sql, check=False
                ).rstrip()
            )
        return "\n".join(lines) + "\n"
    finally:
        docker("rm", "-f", PG, check=False)


def main() -> None:
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    out = Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    images = {
        "coraza": image("deploy/overlays/local/coraza.yaml"),
        "juiceShop": image("deploy/base/juice-shop.yaml"),
        "postgres": image("deploy/overlays/local/postgres.yaml"),
    }
    docker("network", "create", NETWORK)
    try:
        docker(
            "run",
            "-d",
            "--name",
            JUICE,
            "--network",
            NETWORK,
            "-p",
            f"127.0.0.1:{JUICE_PORT}:3000",
            images["juiceShop"],
        )
        wait_ok(JUICE_PORT, {}, 180)
        coraza = {
            name: run_coraza(name, env, out, images["coraza"])
            for name, env in SETTINGS.items()
        }
    finally:
        docker("rm", "-f", JUICE, check=False)
        docker("network", "rm", NETWORK, check=False)
    (out / "postgres-limits.txt").write_text(
        run_postgres(images["postgres"]), encoding="utf-8", newline="\n"
    )
    (out / "summary.json").write_text(
        json.dumps(coraza, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    env = {
        "kind": "local-probe",
        "note": "로컬 Docker에서 한 번 돌린 동작 확인. 성능·탐지 수치로 쓰지 않는다.",
        "date": datetime.now(UTC).date().isoformat(),
        "os": platform.platform(),
        "docker": docker("version", "--format", "{{.Server.Version}}").strip(),
        "images": images,
    }
    (out / "env.json").write_text(
        json.dumps(env, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    print(json.dumps(coraza, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
