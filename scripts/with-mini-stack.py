"""미니 스택에 붙어서 명령 하나를 돌린다(just aws-measure, just aws-measure-v1, just control-plane-run-aws).

ALB는 VPC 안에서만 닿는다. EC2를 거치는 SSM 포트 포워딩을 ALB의 주소마다 하나씩 연다.
바꾼 정책은 주소마다 따로 켜지므로 주소마다 물을 수 있어야 한다.
명령에는 AWS_WAF_* 환경 변수와, 스택의 두 역할을 쓰는 프로필이 든 임시 AWS 설정 파일을 넘긴다.
끝나면 포워딩을 닫고 설정 파일을 지운다.

사용: python scripts/with-mini-stack.py <명령> [인자...]
"""

import http.client
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

STACK = Path(__file__).resolve().parents[1] / "infra" / "terraform" / "mini-stack"
PROFILE = "defenseloop"
EXECUTOR_PROFILE = "mini-stack-waf-executor"
LOG_PROFILE = "mini-stack-waf-log-reader"
FIRST_PORT = 18091
READY_SECONDS = 5 * 60  # apply 직후에는 인스턴스와 앱이 뜨는 중이다.
RETRY_SECONDS = 5
KEEP_ALIVE_SECONDS = 5 * 60  # SSM은 기본 20분 동안 쓰지 않은 세션을 끊는다.


def stack_outputs() -> dict[str, str]:
    done = subprocess.run(["terraform", f"-chdir={STACK}", "output", "-json"], capture_output=True, encoding="utf-8")
    if done.returncode != 0:
        sys.exit(done.stderr.strip())
    outputs = {name: str(item["value"]) for name, item in json.loads(done.stdout).items()}
    if not outputs:
        sys.exit(f"미니 스택이 떠 있지 않다. {STACK / 'README.md'}의 순서로 먼저 만든다.")
    return outputs


def alb_addresses(name: str) -> list[str]:
    try:
        found = socket.getaddrinfo(name, 80, socket.AF_INET, socket.SOCK_STREAM)
    except socket.gaierror as e:
        sys.exit(f"ALB 이름을 찾지 못했다({e}). 공유기나 DNS가 사설 IP 응답을 막는지 본다.")
    return sorted({str(item[4][0]) for item in found})


def is_open(port: int) -> bool:
    with socket.socket() as s:
        s.settimeout(1)
        return s.connect_ex(("127.0.0.1", port)) == 0


class Tunnel:
    """이 PC의 포트 하나 → EC2 → ALB 주소 하나."""

    def __init__(self, instance: str, region: str, address: str, port: int) -> None:
        self.address = address
        self.port = port
        self.command = [
            "aws", "ssm", "start-session", "--profile", PROFILE, "--region", region, "--target", instance,
            "--document-name", "AWS-StartPortForwardingSessionToRemoteHost",
            "--parameters", f"host={address},portNumber=80,localPortNumber={port}",
        ]  # fmt: skip
        self.open()

    def open(self) -> None:
        # Ctrl+C가 포워딩에는 가지 않게 한다. aws만 죽고 session-manager-plugin이 포트를 쥔 채 남을 수 있다.
        if sys.platform == "win32":
            self.process = subprocess.Popen(
                self.command,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                creationflags=subprocess.CREATE_NEW_PROCESS_GROUP,
            )
        else:
            self.process = subprocess.Popen(
                self.command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, start_new_session=True
            )

    def reopen_if_closed(self) -> None:
        if self.process.poll() is not None:
            print(f"ALB 주소 {self.address}로 가는 포워딩이 끊겨 다시 연다.", file=sys.stderr)
            self.open()

    def answers(self) -> bool:
        """ALB를 지나 앱까지 닿는지. 앱이 아직 뜨지 않았으면 ALB가 5xx를 준다."""
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            # User-Agent가 없으면 AWS 규칙(NoUserAgent_HEADER)에 걸려 앱이 이 요청으로 사건을 만들 수 있다.
            conn.request("GET", "/", headers={"Host": "juice-shop.lab", "User-Agent": "defenseloop-mini-stack"})
            return conn.getresponse().status < 500
        except OSError, http.client.HTTPException:
            return False
        finally:
            conn.close()

    def close(self) -> None:
        if self.process.poll() is not None:
            return
        # aws가 띄운 session-manager-plugin까지 함께 끝낸다. aws만 끝내면 포트를 쥔 채 남는다.
        if sys.platform == "win32":
            subprocess.run(["taskkill", "/T", "/F", "/PID", str(self.process.pid)], capture_output=True)
        else:
            subprocess.run(["pkill", "-P", str(self.process.pid)])
            self.process.terminate()
        self.process.wait()


def wait_until_ready(tunnels: list[Tunnel]) -> None:
    deadline = time.monotonic() + READY_SECONDS
    while not all([tunnel.answers() for tunnel in tunnels]):
        if time.monotonic() > deadline:
            sys.exit("앱이 답하지 않는다. EC2의 SSM 연결과 ALB 대상 그룹의 상태를 본다.")
        time.sleep(RETRY_SECONDS)
        for tunnel in tunnels:
            tunnel.reopen_if_closed()


def write_config(path: Path, region: str, roles: dict[str, str]) -> None:
    base = Path(os.environ.get("AWS_CONFIG_FILE", Path.home() / ".aws" / "config")).read_text(encoding="utf-8")
    for profile, role in roles.items():
        base += f"\n[profile {profile}]\nrole_arn = {role}\nsource_profile = {PROFILE}\nregion = {region}\n"
    path.write_text(base, encoding="utf-8")


def run(command: list[str], env: dict[str, str], tunnels: list[Tunnel]) -> int:
    child = subprocess.Popen(command, env=env)
    last_used = time.monotonic()
    while True:
        try:
            try:
                return child.wait(timeout=RETRY_SECONDS)
            except subprocess.TimeoutExpired:
                for tunnel in tunnels:
                    tunnel.reopen_if_closed()
                if time.monotonic() - last_used > KEEP_ALIVE_SECONDS:
                    last_used = time.monotonic()
                    for tunnel in tunnels:
                        tunnel.answers()
        except KeyboardInterrupt:  # Ctrl+C는 명령에도 간다. 명령이 끝나기를 기다린다.
            return child.wait()


def main() -> int:
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    if shutil.which("session-manager-plugin") is None:
        sys.exit(
            "session-manager-plugin이 없다. winget install Amazon.SessionManagerPlugin으로 설치하고 터미널을 새로 연다."
        )
    if subprocess.run(
        ["aws", "sts", "get-caller-identity", "--profile", PROFILE], stdout=subprocess.DEVNULL
    ).returncode:
        sys.exit(f"aws login --profile {PROFILE}으로 먼저 로그인한다.")
    outputs = stack_outputs()
    region = outputs["web_acl_arn"].split(":")[3]
    addresses = alb_addresses(outputs["alb_dns_name"])
    ports = range(FIRST_PORT, FIRST_PORT + len(addresses))
    if used := [str(port) for port in ports if is_open(port)]:
        sys.exit(f"포트 {', '.join(used)}을 다른 프로그램이 쓰고 있다.")

    tunnels: list[Tunnel] = []
    with tempfile.TemporaryDirectory() as tmp:
        config = Path(tmp) / "config"
        roles = {EXECUTOR_PROFILE: outputs["waf_executor_role_arn"], LOG_PROFILE: outputs["waf_log_reader_role_arn"]}
        write_config(config, region, roles)
        try:
            for port, address in zip(ports, addresses, strict=True):
                tunnels.append(Tunnel(outputs["app_instance_id"], region, address, port))
            print(f"ALB 주소 {len(addresses)}개로 포워딩을 연다. 앱이 답할 때까지 기다린다.")
            wait_until_ready(tunnels)
            urls = [f"http://127.0.0.1:{port}" for port in ports]
            env = {
                **os.environ,
                "AWS_CONFIG_FILE": str(config),
                "AWS_WAF_REGION": region,
                "AWS_WAF_EXECUTOR_PROFILE": EXECUTOR_PROFILE,
                "AWS_WAF_LOG_PROFILE": LOG_PROFILE,
                "AWS_WAF_LOG_GROUP": outputs["waf_log_group"],
                "AWS_WAF_WEB_ACL_NAME": outputs["web_acl_name"],
                "AWS_WAF_WEB_ACL_ID": outputs["web_acl_id"],
                "AWS_WAF_URL": urls[0],
                "AWS_WAF_PROBE_URLS": ",".join(urls),
            }
            return run(sys.argv[1:], env, tunnels)
        finally:
            for tunnel in tunnels:
                tunnel.close()


if __name__ == "__main__":
    sys.exit(main())
