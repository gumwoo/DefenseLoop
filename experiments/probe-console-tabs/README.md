# 콘솔 탭을 여러 개 열 때와, 세션이 끝난 뒤 다시 로그인할 때

[TS-005](../../docs/troubleshooting/TS-005-console-tabs-stall-and-login-403.md)의 원자료다. 콘솔을 세 벌 빌드해 실제 control-plane에 붙이고, Chrome으로 같은 순서를 돌렸다.
**동작 확인용이다.** 한 PC에서 한 번 돌린 기록이고 성능 수치로 쓰지 않는다.

- 환경: [`results/env.json`](results/env.json)
- 원자료: [`results/before.json`](results/before.json), [`results/connection-only.json`](results/connection-only.json), [`results/after.json`](results/after.json)

## 실행

Docker, JDK 21, Node.js 22 이상, Chrome, `just`, `uv`가 있으면 된다. `npm ci`를 먼저 한다. Git Bash에서 돌린다.

1. 시험용 비밀번호로 해시 파일을 만든다. `.env`는 쓰지 않는다. `just console-login operator`와 `just console-login auditor`가 내는 `CONSOLE_..._PASSWORD_HASH=` 줄 둘을 저장소 밖의 파일 하나에 넣는다.
2. control-plane을 시험용 주소로 띄운다.

   ```
   DEFENSELOOP_AUTH_CONSOLEHOST=127.0.0.1 SERVER_ADDRESS=127.0.0.1 SERVER_PORT=18210 just control-plane-run <해시 파일>
   ```

3. 다른 창에서 돌린다. 2분쯤 걸린다.

   ```
   OPERATOR_PASSWORD=<시험용 비밀번호> node experiments/probe-console-tabs/run.mjs
   npx prettier --write experiments/probe-console-tabs/results
   ```

## 방법

콘솔 세 벌은 지금 코드(`apps/console`)에서 이렇게 만든다.

- `before`: `src/events.ts`, `app/_components/Console.tsx`, `src/api.ts`, `app/_components/LoginScreen.tsx`를 `251bbfb`의 것으로 되돌린다.
- `connection-only`: `src/api.ts`와 `app/_components/LoginScreen.tsx`만 되돌리고, `Console.tsx`에서 로그인 화면에 토큰을 넘기는 한 줄을 되살린다. 로그인 직전에 토큰을 새로 받지 않는 콘솔이다.
- `after`: 그대로.

Chrome은 화면 없이(`--headless=new`) 임시 프로필로 띄운다. 스크립트가 콘솔을 내주고 `/api` 요청은 control-plane으로 넘긴다. 넘기면서 열린 스트림 수를 세고, 세션 요청과 스트림 요청마다 보낸 세션과 받은 세션을 적는다(목록과 상세 요청은 적지 않는다). 세션 ID와 토큰은 남기지 않고 S1, S2로 부른다.

| 항목                           | 하는 일                                                                                               |
| ------------------------------ | ----------------------------------------------------------------------------------------------------- |
| `tabs`                         | 탭을 여덟 개까지 하나씩 앞에 연다. 5초 안에 목록이 안 보이면 멈춘 것으로 센다                         |
| `moves`                        | 탭 하나에서 주소를 바꿔 목록과 상세를 20번 오간다. 열리지 않으면 거기서 멈춘다                        |
| `loginAfterLogoutInAnotherTab` | 탭 하나를 뒤에 두고 다른 탭에서 로그아웃한 뒤, 뒤에 있던 탭으로 돌아와 로그인한다                     |
| `loginAfterSessionEnded`       | 위와 같고, 로그아웃 단추 대신 요청으로 세션만 끝낸다                                                  |
| `loginSideBySide`              | 창 두 개를 모두 보이게 두고, 한쪽에서 로그아웃한 뒤 옆 창도 로그인 화면이 되면 처음 창에서 로그인한다 |

## 결과

|                                | before          | connection-only  | after            |
| ------------------------------ | --------------- | ---------------- | ---------------- |
| `tabs`                         | 8개 가운데 5개  | 8개 가운데 8개   | 8개 가운데 8개   |
| `moves`                        | 20번 가운데 5번 | 20번 가운데 20번 | 20번 가운데 20번 |
| `loginAfterLogoutInAnotherTab` | 5번 가운데 5번  | 5번 가운데 1번   | 5번 가운데 5번   |
| `loginAfterSessionEnded`       | 5번 가운데 4번  | 5번 가운데 1번   | 5번 가운데 5번   |
| `loginSideBySide`              | 5번 가운데 0번  | 5번 가운데 0번   | 5번 가운데 5번   |

로그인 셋은 로그인된 횟수다. 로그인된 것은 모두 `POST /api/session`에 204, 막힌 것은 모두 403을 받았다.

## 한계

- 기록을 남긴 것은 한 번이다. 막히는 횟수는 요청 순서에 따라 돌릴 때마다 조금씩 달랐다(다른 회차의 기록은 남기지 않았다). `after`는 막힌 적이 없다.
- 세 벌을 동시에 돌린다. 스크립트를 고치는 동안 탭이 늦게 뜬 적이 있어 `tabs`의 기준을 5초로 뒀다(기록을 남기지 않았고 까닭은 확인하지 않았다). `moves`의 기준은 2.5초다.
- 세션을 유휴 시간(30분)으로 끝내 보지는 않았다. Chrome만 봤다.
- `after`는 실행할 때의 코드다. 콘솔이 많이 바뀌면 되돌린 파일이 맞지 않아 `before`가 빌드되지 않을 수 있다.
