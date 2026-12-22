"""콘솔 계정의 비밀번호 해시를 만든다.

비밀번호는 비밀번호 관리자에서 무작위로 만들어 붙여 넣는다. 화면에 보이지 않게 두 번 받고, 해시만 출력한다.
비밀번호를 출력하면 터미널 기록에 남는다.
형식은 Spring Security의 Pbkdf2PasswordEncoder.defaultsForSpringSecurity_v5_8()과 같다.
"""

import getpass
import hashlib
import secrets
import sys

ACCOUNTS = ("operator", "auditor")
MIN_LENGTH = 20


def read_password(prompt: str) -> str:
    # 터미널이면 화면에 보이지 않게 받는다. 아니면(파이프, 테스트) 표준 입력에서 한 줄을 읽는다.
    if sys.stdin.isatty():
        return getpass.getpass(prompt)
    print(prompt, end="", file=sys.stderr, flush=True)
    return sys.stdin.readline().rstrip("\r\n")


def main() -> None:
    if len(sys.argv) != 2 or sys.argv[1] not in ACCOUNTS:
        sys.exit(f"사용법: just console-login <{'|'.join(ACCOUNTS)}>")
    account = sys.argv[1]
    password = read_password(f"{account} 비밀번호(비밀번호 관리자에서 만든 {MIN_LENGTH}자 이상): ")
    if len(password) < MIN_LENGTH:
        sys.exit(f"비밀번호는 {MIN_LENGTH}자 이상이어야 한다.")
    if read_password("한 번 더: ") != password:
        sys.exit("두 번 입력한 비밀번호가 다르다.")
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 310_000, 32)
    print(".env에 넣을 줄:")
    print(f"CONSOLE_{account.upper()}_PASSWORD_HASH={(salt + digest).hex()}")


if __name__ == "__main__":
    main()
