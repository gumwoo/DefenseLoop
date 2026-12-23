# TS-005 · 콘솔 탭을 여섯 개 열면 멈추고, 그것을 고치자 로그인이 막힘

- 날짜: 2026-12-23
- 영향: 콘솔 화면. 머지하기 전에 검증하다 찾았고 실제로 겪은 장애는 아니다.
  - 탭 멈춤: 사건 스트림이 들어온 PR 21(`a48eb69`)부터 `main`에 있던 문제다.
  - 로그인 막힘: 이것도 `main`에 있었다. 콘솔을 둘 열어 두고 한쪽에서 로그아웃한 뒤 3초쯤 지나 다시 로그인하면 막힌다(잰 것은 나란히 띄운 두 창이다). 뒤에 있던 탭으로 돌아왔을 때 대부분 막히는 것은 탭 멈춤을 고치면서 새로 생겼고, `main`에 들어간 적은 없다.
- 관련: [측정 기록](../../experiments/probe-console-tabs/README.md), [콘솔](../design/console.md)의 "실시간 갱신", [콘솔 로그인과 접근 규칙](../design/console-login.md)
- 상태: 해결. 보이는 창을 여섯 개 이상 나란히 띄우는 경우는 남았다(아래 "남은 문제")

## 증상

**탭 멈춤.** 콘솔 탭을 하나씩 늘리면 여섯 번째부터 목록이 뜨지 않는다. 탭 하나에서 주소를 직접 바꿔 목록과 상세를 오가도 5번 <!-- src: ../../experiments/probe-console-tabs/results/before.json :: moves.opened -->까지만 열리고 다음에 멈춘다. 오류 메시지는 없다.

**로그인 막힘.** 맞는 비밀번호를 넣어도 "로그인하지 못했습니다. 페이지를 새로 고친 뒤 다시 시도하세요."가 나온다. 응답은 401이 아니라 403이다. 두 경우에 나온다.

- 뒤에 있던 탭으로 돌아왔는데 그 사이 세션이 끝나 로그인 화면으로 바뀐 경우. 탭 멈춤을 고친 뒤에 나왔다.
- 창 두 개를 나란히 띄우고 한쪽에서 로그아웃한 뒤, 그 창에서 다시 로그인하는 경우.

## 재현

[측정 기록](../../experiments/probe-console-tabs/README.md)의 "실행"대로 control-plane을 띄우고 `run.mjs`를 돌린다. 연결, 세션 확인, 로그인을 맡은 파일 네 개를 `251bbfb`의 것으로 되돌린 콘솔과 지금 콘솔을 빌드해, 실제 control-plane에 붙이고 Chrome으로 같은 순서를 돌린다.

## 조사

1. 멈춘 순간에 열려 있던 사건 스트림(SSE)은 6개 <!-- src: ../../experiments/probe-console-tabs/results/before.json :: tabs.each[5].openStreams -->였다. 콘솔은 탭마다 스트림을 하나씩 열어 두고, Chrome은 HTTP/1.1에서 주소 하나에 연결을 6개까지만 연다. 스트림이 연결을 다 차지해 목록을 읽을 연결이 없었다.
2. 탭 하나에서 주소를 옮겨도 스트림이 6개 <!-- src: ../../experiments/probe-console-tabs/results/before.json :: moves.openStreams --> 열려 있었다. 떠난 화면을 브라우저가 뒤로 가기용으로 보관하는 동안에도 스트림이 닫히지 않은 것으로 보인다(열린 스트림 수로 미룬 것이고, 보관 여부를 따로 재지는 않았다).
3. 보이지 않는 탭은 스트림을 닫게 했다. 그랬더니 가려진 탭은 다른 탭에서 로그아웃하거나 계정을 바꾼 것을 모르게 됐다. 그래서 다시 보일 때 `GET /api/session`으로 세션을 확인하게 했다.
4. 여기서 다 된 줄 알았다. 확인한 것은 탭 두 개가 이미 로그인 화면일 때뿐이었다. 독립 검증에서, 작업 화면이던 탭이 돌아오면서 로그인 화면으로 바뀐 경우에 로그인이 막히는 것이 나왔다.
5. 요청마다 보낸 세션과 받은 세션을 적었다. 아래는 [`connection-only.json`](../../experiments/probe-console-tabs/results/connection-only.json)의 `loginAfterLogoutInAnotherTab`에서 막힌 첫 시도다. S6, S7는 세션 ID 대신 붙인 이름이다.

```
12ms GET /api/session (배경): S6 → 200, S7
13ms GET /api/incidents/events: S6 → 401
20ms GET /api/session (배경): S7 → 200, S8
341ms POST /api/session: S8 → 403
```

## 원인

**탭 멈춤**은 위 1, 2가 원인이다.

**로그인 막힘**은 화면이 든 CSRF 토큰과 쿠키의 세션이 어긋난 것이다. 토큰은 세션마다 다르다.

서버의 `IdleSessionFilter`는 스트림이나 배경 요청(`DefenseLoop-Background` 헤더가 붙은, 사람이 하지 않은 요청)이 온 세션에 마지막 사용 시각이 없으면 그 세션을 끝낸다. 시각은 이미 있던 세션으로 그 밖의 요청이 올 때만 적는다. 그래서 `GET /api/session`이 막 만든 세션은 다음 요청이 올 때까지 시각이 없다.

돌아온 탭에서는 이렇게 된다.

1. 탭이 세션을 두 번 확인한다. 하나는 다시 보일 때의 확인(12ms)이고, 하나는 스트림이 401을 받은 뒤의 확인(20ms)이다. 둘 다 배경 요청이다.
2. 첫 번째 확인이 새 세션 S7을 만들고 그 토큰을 준다. 화면은 이 토큰을 들고 로그인 화면으로 바뀐다.
3. 두 번째 확인은 S7을 보낸다. S7에는 시각이 없으므로 서버가 끝내고 S8을 새로 만든다.
4. 작업 화면은 이미 사라졌으므로 두 번째 응답의 토큰은 버려진다. 화면은 S7의 토큰을, 쿠키는 S8을 들고 있다. 로그인하면 403이다.

스트림이 401을 받기 전에 화면이 먼저 바뀌면 두 번째 확인이 나가지 않아 로그인된다. "연결만 고침"에서 돌아온 탭의 로그인 10번 가운데 막힌 8번은 모두 확인이 두 번, 로그인된 2번은 모두 한 번이었다.

나란히 띄운 두 창에서는 왼쪽 창이 로그아웃해 새 세션과 토큰을 받는다. 약 3초 뒤 오른쪽 창의 스트림이 그 세션으로 다시 연결하면, 시각이 없는 세션이라 서버가 끝내고 401을 준다. 왼쪽 창의 토큰은 이때 쓸모없어진다. 탭이 보이는지와 상관없는 일이라 고치기 전에도 막혔다.

고치기 전에 돌아온 탭에서 대체로 로그인이 됐던 것은, 뒤에 있는 동안 스트림이 401을 받아 화면이 바뀌고 그때 토큰을 한 번 더 받았기 때문이다. 다만 두 탭이 거의 동시에 401을 받으면 저마다 세션을 새로 만들어, 고치기 전에도 막힐 때가 있었다(아래 표의 5번 가운데 1번).

## 해결

- [`events.ts`](../../apps/console/src/events.ts): 보이지 않는 탭은 스트림을 닫고, 다시 보이면 마지막 위치부터 이어 받는다. 떠난 화면도 보이지 않는 화면이라 함께 풀린다.
- [`Console.tsx`](../../apps/console/app/_components/Console.tsx): 다시 보일 때 세션을 확인한다.
- [`api.ts`](../../apps/console/src/api.ts): 로그인을 보내기 직전에 `GET /api/session`으로 토큰을 새로 받는다. 화면이 뜬 뒤 세션이 몇 번 바뀌었든 그때의 세션에 맞는 토큰을 쓴다.

고르지 않은 방법:

- 탭끼리 스트림 하나를 나눠 쓰기(`SharedWorker` 등): 탭 사이에 이벤트를 나르는 코드가 는다. 보이지 않는 동안 갱신할 이유가 없다.
- 세션 확인 두 번을 하나로 합치기: 다른 창이 보내는 요청은 막지 못한다. 나란히 띄운 두 창에서는 그대로 막힌다.
- 서버가 시각이 없는 세션을 끝내지 않게 하기: 화면이 든 토큰이 다른 이유로 낡는 것은 막지 못한다. 두 탭이 저마다 세션을 새로 만드는 경우가 그렇다.

## 검증

세 벌을 같은 순서로 돌렸다. "연결만 고침"은 최종 코드에서 로그인 쪽(`api.ts`, `LoginScreen.tsx`)만 되돌린 것이다.

| 시험                                                              | 고치기 전                                                                                                           | 연결만 고침                                                                                                                  | 최종                                                                                                               |
| ----------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------ |
| 탭 8개 가운데 목록이 뜬 탭                                        | 5개 <!-- src: ../../experiments/probe-console-tabs/results/before.json :: tabs.listShown -->                        | 8개 <!-- src: ../../experiments/probe-console-tabs/results/connection-only.json :: tabs.listShown -->                        | 8개 <!-- src: ../../experiments/probe-console-tabs/results/after.json :: tabs.listShown -->                        |
| 주소로 20번 옮기는 동안 열린 횟수                                 | 5번 <!-- src: ../../experiments/probe-console-tabs/results/before.json :: moves.opened -->                          | 20번 <!-- src: ../../experiments/probe-console-tabs/results/connection-only.json :: moves.opened -->                         | 20번 <!-- src: ../../experiments/probe-console-tabs/results/after.json :: moves.opened -->                         |
| 다른 탭에서 로그아웃한 뒤, 돌아온 탭에서 로그인(5번)              | 5번 <!-- src: ../../experiments/probe-console-tabs/results/before.json :: loginAfterLogoutInAnotherTab.loggedIn --> | 1번 <!-- src: ../../experiments/probe-console-tabs/results/connection-only.json :: loginAfterLogoutInAnotherTab.loggedIn --> | 5번 <!-- src: ../../experiments/probe-console-tabs/results/after.json :: loginAfterLogoutInAnotherTab.loggedIn --> |
| 세션이 끝난 뒤, 돌아온 탭에서 로그인(5번)                         | 4번 <!-- src: ../../experiments/probe-console-tabs/results/before.json :: loginAfterSessionEnded.loggedIn -->       | 1번 <!-- src: ../../experiments/probe-console-tabs/results/connection-only.json :: loginAfterSessionEnded.loggedIn -->       | 5번 <!-- src: ../../experiments/probe-console-tabs/results/after.json :: loginAfterSessionEnded.loggedIn -->       |
| 나란히 보이는 두 창 가운데 한쪽에서 로그아웃하고 다시 로그인(5번) | 0번 <!-- src: ../../experiments/probe-console-tabs/results/before.json :: loginSideBySide.loggedIn -->              | 0번 <!-- src: ../../experiments/probe-console-tabs/results/connection-only.json :: loginSideBySide.loggedIn -->              | 5번 <!-- src: ../../experiments/probe-console-tabs/results/after.json :: loginSideBySide.loggedIn -->              |

- 최종에서는 탭을 8개까지 여는 동안 열린 스트림이 늘 1개 <!-- src: ../../experiments/probe-console-tabs/results/after.json :: tabs.each[7].openStreams -->였다.
- 최종의 로그인 15번은 모두 로그인 직전에 받은 세션으로 보냈고 204를 받았다.
- 한 PC에서 한 번 돌린 동작 확인이고 성능 수치로 쓰지 않는다. 막히는 횟수는 요청 순서에 따라 돌릴 때마다 조금씩 달랐다.
- 세션은 요청으로 끝냈고, 유휴 시간 30분이 지나기를 기다려 보지는 않았다.
- Chrome만 봤다. 다른 브라우저와 HTTP/2는 보지 않았다.

## 남은 문제

- **보이는 창을 여섯 개 이상 나란히 띄우면** 여전히 스트림이 연결을 다 차지한다. 드문 경우라 [콘솔](../design/console.md)의 "아직 하지 않은 것"에만 적었다.
- 토큰을 받고 로그인을 보내기까지의 몇 ms 사이에 다른 탭의 스트림이나 배경 요청이 끼어들면 다시 403이 날 수 있다. 코드로 본 것이고 겪지는 않았다. 다시 누르면 토큰을 새로 받는다.
- `IdleSessionFilter`의 주석은 시각이 없는 세션을 "SSE 말고는 아무 요청도 하지 않은 세션"이라고 설명한다. 막 만든 세션도 여기에 들어가므로 정확하지 않다. 이번에는 서버 코드를 고치지 않아 그대로다.

## 재발 방지

- 자동 테스트는 없다. 저장소에 브라우저 테스트 도구가 없어 위 스크립트로만 확인했다. 콘솔의 세션, 로그인, 스트림을 고치면 이 스크립트를 다시 돌린다.
- 세션이 얽힌 화면은 가짜 서버로만 보지 않는다. 로그인 막힘은 실제 control-plane의 세션 규칙이 있어야 나온다.
- 화면을 띄울 때 받은 CSRF 토큰을 오래 들고 있지 않는다.
