"""콘솔 계정의 비밀번호를 무작위로 만들고, 비밀번호와 해시를 한 번 출력한다.

형식은 Spring Security의 Pbkdf2PasswordEncoder.defaultsForSpringSecurity_v5_8()과 같다.
비밀번호는 저장하지 않는다. 잃어버리면 다시 만든다.
"""

import hashlib
import secrets
import sys

ACCOUNTS = ("operator", "auditor")


def main() -> None:
    if len(sys.argv) != 2 or sys.argv[1] not in ACCOUNTS:
        sys.exit(f"사용법: just console-login <{'|'.join(ACCOUNTS)}>")
    account = sys.argv[1]
    password = secrets.token_urlsafe(18)
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 310_000, 32)
    print(f"{account} 비밀번호(다시 볼 수 없다): {password}")
    print(".env에 넣을 줄:")
    print(f"CONSOLE_{account.upper()}_PASSWORD_HASH={(salt + digest).hex()}")


if __name__ == "__main__":
    main()
