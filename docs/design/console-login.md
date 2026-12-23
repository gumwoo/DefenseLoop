# 콘솔 로그인과 접근 규칙

누가 콘솔 API를 부를 수 있는지의 규칙이다. 세션 쿠키 로그인을 고른 이유와 다른 방법은 기술선택 근거 4-7절에 있다.

- 구현은 `auth` 모듈의 [`AuthConfiguration`](../../services/control-plane/src/main/java/io/github/gumwoo/defenseloop/auth/AuthConfiguration.java)과 [`SessionController`](../../services/control-plane/src/main/java/io/github/gumwoo/defenseloop/auth/SessionController.java)다. 다른 모듈은 `auth`에 의존하지 않는다. 승인 API는 로그인한 계정을 요청의 `Principal`로 받는다.
- 로그인 화면은 아래 API를 쓰는 콘솔의 `LoginScreen`이다([콘솔](console.md)).

## 세션 API

| 요청                  | 하는 일                                                | 응답                                          |
| --------------------- | ------------------------------------------------------ | --------------------------------------------- |
| `GET /api/session`    | 로그인한 계정과 CSRF 토큰을 준다. 로그인 없이 부른다   | `{"user": …, "csrf": {"header", "token"}}`    |
| `POST /api/session`   | 로그인. 폼 형식의 `username`, `password`               | 204. 계정이 없든 비밀번호가 틀리든 401로 같다 |
| `DELETE /api/session` | 로그아웃. 세션을 끝내고 그 세션의 사건 스트림도 끝낸다 | 204                                           |

- `user`는 `{"id", "role"}`이다. 로그인하지 않았으면 `user`를 빼고 보낸다. API 문서와 콘솔 타입에 생략 가능으로 적히는 것과 맞춘다.
- 상태를 바꾸는 요청(로그인, 로그아웃, 승인, 반려, 사건 닫기)은 `token`을 `header` 이름의 헤더로 보낸다. 없으면 403이다. 로그인하면 토큰이 바뀌므로 다시 받는다.
- 로그인하지 않은 요청은 401, 역할이 모자란 요청은 403이다. 로그인 페이지로 보내지 않는다.

## 역할

기획서 3절의 역할 가운데 지금 쓸 기능이 있는 둘만 뒀다. 계정 하나에 역할 하나다.

| 역할                | 사건 조회·이벤트 | 승인·반려·사건 닫기 |
| ------------------- | ---------------- | ------------------- |
| `SECURITY_OPERATOR` | 예               | 예                  |
| `AUDITOR`           | 예               | 아니오              |

- `/api/**`의 GET은 두 역할 모두 부를 수 있다. 상태를 바꾸는 API는 하나씩 규칙을 추가해야 열린다. 규칙이 없으면 403이다.
- 감사 로그의 `actor`는 `user:<계정 ID>`다. 계정 ID에는 소문자, 숫자, `-`만 쓸 수 있어 `system:`으로 시작하는 기록과 섞이지 않는다.

## 정적 파일

`local` 프로필에서는 control-plane이 콘솔(`apps/console/out/`)을 API와 같은 주소에서 내준다([콘솔](console.md)).

- 로그인 없이 GET으로 열리는 경로는 `/`, `/index.html`, `/index.txt`, `/__next.*`, `/_next/**`뿐이다(`AuthConfiguration.CONSOLE_FILES`). 로그인 화면을 그리려면 로그인 전에 받아야 하는 파일이다.
- 그 밖의 경로는 위 규칙을 그대로 따른다. `/api/**`가 아닌 다른 파일(`/404.html` 등)은 규칙이 없어 거절된다(`denyAll`). 로그인 전이면 401이다(`ConsoleLoginTest`).
- 콘솔 주소 제한(아래)은 정적 파일에도 똑같이 걸린다.

## 콘솔 주소

콘솔은 `defenseloop.auth.console-host`(기본값 `127.0.0.2`)로만 연다. 다른 이름이나 주소로 온 요청은 로그인까지 모두 403이고 쿠키도 만들지 않는다.

- 이유는 실습 앱이다. 쿠키는 포트를 구분하지 않는다(RFC 6265bis 8.5절). 콘솔을 `localhost`에서 열면 `localhost:13000`에 띄운 Juice Shop에도 콘솔의 세션 쿠키가 간다. 일부러 취약하게 만든 앱이므로 장악됐다고 봐야 하고, 그 쿠키를 쓰면 승인까지 된다. 대역으로 띄운 서버로 확인했다.
- 이름만 나누는 것으로는 모자란다. `console.localhost`와 `localhost`는 둘 다 127.0.0.1이다. 실습 앱의 페이지가 스스로 `console.localhost:13000`으로 옮겨 가면 같은 사이트가 되어 콘솔 쿠키를 받는다(확인). 그래서 IP 주소를 나눴다. `127.0.0.1`에만 띄운 실습 앱은 `127.0.0.2`의 요청을 받을 수 없다(확인).
- **실습 앱을 `127.0.0.2`나 `0.0.0.0`에 띄우면 이 보호가 없어진다.** `kubectl port-forward`는 `--address`를 주지 않으면 `localhost`에만 띄운다.
- 자기 도메인을 이 PC로 돌린 웹 페이지(DNS rebinding)도 이 규칙이 막는다. 아래 `/actuator`만 예외다.
- `X-Forwarded-Host`는 쓰지 않는다(`server.forward-headers-strategy: none`). 요청하는 쪽이 넣을 수 있는 값인데, Spring Boot는 Kubernetes에서 이 처리를 기본으로 켠다. ALB 뒤에 두고 HTTPS로 열 때는 다시 정해야 한다.
- `/actuator/**`는 예외다. 헬스 체크와 Prometheus는 Pod IP로 부르고 로그인하지 않는다. 열린 것은 `health`, `info`, `prometheus`뿐이다. 다른 이름으로 와도 답하므로 DNS rebinding 페이지도 읽을 수 있다. Prometheus 지표를 넣을 때 다시 정한다.
- macOS는 `127.0.0.2`를 쓰려면 따로 추가해야 하는 것으로 안다(확인하지 않았다).

## 세션

- 쿠키는 `HttpOnly`, `Secure`, `SameSite=Strict`다. `Secure`인데도 `http://127.0.0.2`에서 로그인된다(Chromium에서 확인. Safari와 Firefox는 확인하지 않았다).
- 로그인하면 세션 ID가 바뀐다.
- CSRF 토큰은 세션에 두고 `GET /api/session`으로 준다. Spring Security의 SPA용 설정(`csrf.spa()`)은 토큰을 스크립트가 읽는 쿠키에 둔다. 콘솔과 같은 주소로 열린 다른 포트의 페이지가 그 쿠키를 읽어 요청을 위조할 수 있어서 쓰지 않았다(확인).
- 거절하는 요청에는 세션을 만들지 않는다. 기본 저장소는 토큰을 검사하려고 POST에도 세션을 만들어, 다른 페이지가 보내는 요청마다 세션이 쌓인다(확인). 세션은 토큰을 주는 `GET /api/session`에서만 새로 만든다.
- 콘솔은 로그인을 보내기 직전에 `GET /api/session`으로 토큰을 새로 받는다. 화면을 열 때 받은 토큰을 쓰면 로그인이 403으로 막히는 일이 있었다([TS-005](../troubleshooting/TS-005-console-tabs-stall-and-login-403.md)). 막 만든 세션에는 다음 요청이 올 때까지 마지막 요청 시각이 없어서, 그 사이 다른 탭의 스트림이나 `DefenseLoop-Background` 요청이 오면 아래 필터가 그 세션을 끝낸다. 그러면 화면이 들고 있던 토큰이 쓸모없어진다.
- 사람이 한 마지막 요청에서 30분이 지나면 끝난다. 화면을 열어 둔 채 자리를 비우면 아래 이유로 최대 60분쯤이다.
- 세션은 메모리에 있다. control-plane을 다시 시작하면 다시 로그인해야 한다. 여러 대로 늘리면 세션을 나눠 쓸 방법을 정해야 한다. 스트림을 세션과 함께 끝내는 방법(아래)도 메모리 세션에 기대므로 그때 함께 바꾼다.

### 사건 스트림과 세션

접근 규칙은 처음 요청이 들어올 때만 검사한다(`spring.security.filter.dispatcher-types: request`). 기본값은 비동기 응답을 끝낼 때와 오류 응답을 만들 때도 다시 검사하는데, 그러면 로그아웃하거나 탭을 닫을 때 거절 오류가 로그에 남는다(확인).

그래서 아무것도 하지 않으면 로그아웃한 뒤에도 열린 SSE로 사건이 계속 간다(확인).

- 스트림은 자기를 연 세션에 묶여 있다. 세션이 끝나면(로그아웃, 만료) 서버가 스트림을 끝낸다. 브라우저는 3초 뒤 다시 연결하다 401을 받고 멈춘다.
- Tomcat은 SSE 요청이 시작될 때와 끝날 때 모두 세션을 쓴 것으로 친다. 그래서 스트림이 끝나고 다시 연결할 때마다 세션이 늘어난다. 콘솔 탭을 둘 열어 두면 두 스트림이 번갈아 다시 연결하면서, 자리를 비워도 세션이 끝나지 않았다(확인).
- 그래서 SSE가 아닌 요청이 마지막으로 온 시각을 세션에 따로 둔다. SSE를 열거나 다시 열 때 그 시각에서 유휴 시간이 지났으면 세션을 끝낸다([`IdleSessionFilter`](../../services/control-plane/src/main/java/io/github/gumwoo/defenseloop/auth/IdleSessionFilter.java)). SSE 요청은 `Accept: text/event-stream`으로 가린다.
- 콘솔이 이벤트를 받아 다시 읽는 요청과, 스트림이 끊겼거나 탭이 다시 보일 때 로그인 상태를 묻는 요청에는 `DefenseLoop-Background` 헤더를 붙인다. 필터는 이 요청도 SSE처럼 다룬다. 시각을 바꾸지 않고, 유휴 시간이 지났으면 세션을 끝낸다. 이 요청까지 세면 사건이 계속 들어오는 동안 비워 둔 화면이 로그아웃되지 않는다. 헤더를 일부러 붙여도 자기 세션이 일찍 끝날 뿐이다.
- 스트림의 제한 시간은 세션 유휴 시간과 같다. 유휴 시간이 지나기 직전에 다시 연결한 스트림은 거기서 30분을 더 간다. 그래서 자리를 비우면 마지막 요청에서 최대 60분쯤 뒤에 로그아웃된다(계산). 탭 수와는 상관없다. 보이지 않는 탭은 스트림을 닫으므로([콘솔](console.md)의 "실시간 갱신") 그 탭은 다시 볼 때 로그인 화면으로 바뀐다.
- 콘솔은 REST를 주기적으로 부르지 않는다. 사람이 화면을 열거나 무엇을 눌렀을 때 말고는 이벤트를 받았을 때, 스트림을 다시 열 때, 탭이 다시 보일 때 부르고, 이 세 경우와 결정한 뒤 다시 읽는 요청에는 위 헤더를 붙인다.

## 계정

- `defenseloop.auth.accounts`에서 읽는다. 기본 설정에는 없고, 없으면 아무도 로그인할 수 없다.
- `local` 프로필에는 `operator`와 `auditor`가 있다. 비밀번호 해시는 환경 변수로 받는다. 없거나 형식이 틀리면 시작하지 않는다.
- 비밀번호는 비밀번호 관리자에서 무작위로 만든다(20자 이상). 스크립트는 화면에 보이지 않게 받아 해시만 출력한다. 비밀번호를 출력하면 터미널 기록에 남는다. 해시는 PBKDF2(SHA-256, 310,000회)다. Spring Security의 `Pbkdf2PasswordEncoder`와 형식이 같다.

처음 한 번:

1. 비밀번호 관리자에서 계정마다 무작위 비밀번호를 만든다.
2. `just console-login operator`와 `just console-login auditor`를 실행하고 비밀번호를 두 번씩 붙여 넣는다. `.env`에 넣을 해시 줄이 나온다. 파일은 고치지 않는다. PowerShell에서 `sh`를 찾지 못하면 Git Bash를 거쳐 부른다(`& "C:\Program Files\Git\bin\bash.exe" -c "just console-login operator"`).
3. 해시 줄을 `.env`에 넣는다.
4. `just console-build`로 콘솔을 만들고 `just control-plane-run`으로 띄운다. `http://127.0.0.2:8080/`을 연다. DB는 Testcontainers가 만들고, 끄면 지워진다.

## 아직 하지 않은 것

- 로그인 시도 제한. 비밀번호가 무작위 20자 이상이고 이 PC에서만 접속할 수 있어 미뤘다. 콘솔을 밖에 열기 전에 넣는다.
- 세션 최대 시간. 지금은 유휴 시간만 있어, 계속 쓰는 동안에는 로그인이 끝나지 않는다.
- 로그인·로그아웃 기록. 감사 로그에는 사건을 바꾼 기록만 있다.
- 대상 자산별 승인 권한. 지금은 `SECURITY_OPERATOR`면 모든 자산의 대응을 승인한다.
- AWS에서 콘솔을 여는 방법. 지금은 `kubectl port-forward`로 여는 것을 가정했다.

## 참고

- [RFC 6265bis: Cookies, 8.5 Weak Confidentiality](https://datatracker.ietf.org/doc/html/draft-ietf-httpbis-rfc6265bis)
- [Spring Security: Cross Site Request Forgery](https://docs.spring.io/spring-security/reference/servlet/exploits/csrf.html)
- [OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)
