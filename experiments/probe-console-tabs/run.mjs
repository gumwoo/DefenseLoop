/**
 * 탭을 여러 개 열었을 때와, 세션이 끝난 뒤 다시 로그인할 때를 콘솔 세 벌로 견준다(docs/troubleshooting/TS-005).
 *
 * - before: 지금 코드에서 연결·세션 확인·로그인 파일 네 개만 BASE 커밋의 것으로 되돌린 콘솔
 * - connection-only: 보이지 않는 탭의 스트림을 닫지만, 로그인 화면을 띄울 때 받은 토큰으로 로그인하는 콘솔
 * - after: 지금 코드
 *
 * 콘솔은 이 스크립트가 빌드해 내주고, /api 요청은 미리 띄워 둔 control-plane으로 넘긴다.
 * 탭의 보임 상태가 실제로 바뀌어야 하므로 이 PC의 Chrome을 임시 프로필로 띄운다.
 * 실행 방법은 README.md에 있다.
 */
import { execFileSync, spawn } from "node:child_process";
import {
  cpSync,
  createReadStream,
  existsSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { createServer, request } from "node:http";
import { release, tmpdir } from "node:os";
import { dirname, extname, join, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, "../..");
const CONSOLE = join(ROOT, "apps/console");
const BASE = "251bbfb";
const VARIANTS = ["before", "connection-only", "after"];
const TABS = 8;
const MOVES = 20;
const LOGINS = 5;
const STREAM = "/api/incidents/events";

const results = resolve(process.argv[2] ?? join(HERE, "results"));
const upstream = new URL(process.env.CONTROL_PLANE ?? "http://127.0.0.1:18210");
const password = process.env.OPERATOR_PASSWORD;
if (!password) {
  throw new Error("OPERATOR_PASSWORD에 시험용 operator 계정의 비밀번호를 넣는다.");
}

const wait = (ms) => new Promise((done) => setTimeout(done, ms));

// ---- 콘솔 세 벌 빌드

function build(variant) {
  const work = join(HERE, "build", variant); // .gitignore의 build/에 걸린다
  rmSync(work, { recursive: true, force: true });
  for (const name of ["app", "src", "next.config.ts", "package.json", "tsconfig.json"]) {
    cpSync(join(CONSOLE, name), join(work, name), { recursive: true });
  }
  const revert = (file) => {
    const old = execFileSync("git", ["show", `${BASE}:apps/console/${file}`], { cwd: ROOT });
    writeFileSync(join(work, file), old);
  };
  if (variant !== "after") {
    revert("src/api.ts");
    revert("app/_components/LoginScreen.tsx");
  }
  if (variant === "before") {
    revert("src/events.ts");
    revert("app/_components/Console.tsx");
  }
  if (variant === "connection-only") {
    const file = join(work, "app/_components/Console.tsx");
    const now = readFileSync(file, "utf8");
    const old = now.replace("<LoginScreen onLoggedIn", "<LoginScreen csrf={session.csrf} onLoggedIn");
    if (old === now) {
      throw new Error("Console.tsx에서 로그인 화면을 찾지 못했다.");
    }
    writeFileSync(file, old);
  }
  return new Promise((done, fail) => {
    const next = join(ROOT, "node_modules/next/dist/bin/next");
    let output = "";
    const child = spawn(process.execPath, [next, "build"], { cwd: work, stdio: ["ignore", "pipe", "pipe"] });
    child.stdout.on("data", (data) => (output += data));
    child.stderr.on("data", (data) => (output += data));
    child.on("close", (code) =>
      code === 0 ? done(join(work, "out")) : fail(new Error(`${variant} 빌드 실패\n${output}`)),
    );
  });
}

// ---- 정적 파일은 빌드 결과에서, /api는 control-plane으로

async function serve(out) {
  const types = {
    ".html": "text/html; charset=utf-8",
    ".js": "text/javascript",
    ".css": "text/css",
    ".woff2": "font/woff2",
  };
  const state = { streams: 0, log: [] };
  // 세션 ID는 남기지 않고 나온 순서대로 S1, S2로 부른다.
  const aliases = new Map();
  const alias = (cookies) => {
    const id = String(cookies ?? "").match(/JSESSIONID=([^;,]+)/)?.[1];
    if (id !== undefined && !aliases.has(id)) {
      aliases.set(id, `S${aliases.size + 1}`);
    }
    return aliases.get(id);
  };
  const server = createServer((req, res) => {
    const { pathname } = new URL(req.url, "http://localhost");
    if (pathname.startsWith("/api/")) {
      const stream = pathname === STREAM;
      const entry = {
        at: Date.now(),
        method: req.method,
        path: pathname,
        background: req.headers["defenseloop-background"] !== undefined,
        sent: alias(req.headers.cookie),
      };
      const call = request(
        {
          host: upstream.hostname,
          port: upstream.port,
          path: req.url,
          method: req.method,
          headers: { ...req.headers, host: upstream.host },
        },
        (answer) => {
          entry.status = answer.statusCode;
          entry.given = alias(answer.headers["set-cookie"]);
          res.writeHead(answer.statusCode, answer.headers);
          res.flushHeaders();
          answer.pipe(res);
        },
      );
      state.log.push(entry);
      state.streams += stream ? 1 : 0;
      call.on("error", () => res.destroy());
      res.on("close", () => {
        state.streams -= stream ? 1 : 0;
        call.destroy();
      });
      req.pipe(call);
      return;
    }
    const file = resolve(join(out, pathname === "/" ? "index.html" : decodeURIComponent(pathname)));
    if (!file.startsWith(out + sep) || !existsSync(file) || statSync(file).isDirectory()) {
      res.writeHead(404).end();
      return;
    }
    res.writeHead(200, { "Content-Type": types[extname(file)] ?? "application/octet-stream" });
    createReadStream(file).pipe(res);
  });
  await new Promise((done) => server.listen(0, "127.0.0.1", done));
  return {
    state,
    url: `http://127.0.0.1:${server.address().port}`,
    stop: () => server.closeAllConnections() ?? server.close(),
  };
}

// ---- Chrome

async function startChrome() {
  const profile = mkdtempSync(join(tmpdir(), "dl-console-tabs-"));
  const program = [
    process.env.CHROME_PATH,
    "C:/Program Files/Google/Chrome/Application/chrome.exe",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/usr/bin/google-chrome",
  ].find((path) => path && existsSync(path));
  if (!program) {
    throw new Error("Chrome을 찾지 못했다. CHROME_PATH에 실행 파일을 넣는다.");
  }
  const flags = [
    "--headless=new",
    "--remote-debugging-port=0",
    `--user-data-dir=${profile}`,
    "--no-first-run",
    "--window-size=1280,900",
  ];
  const child = spawn(program, [...flags, "about:blank"], { stdio: ["ignore", "ignore", "pipe"] });
  process.on("exit", () => child.kill()); // 도중에 실패해도 남기지 않는다
  const address = await new Promise((done) => {
    let output = "";
    child.stderr.on("data", (data) => {
      output += data;
      const found = output.match(/ws:\/\/\S+/);
      if (found) {
        done(found[0]);
      }
    });
  });
  const socket = new WebSocket(address);
  await new Promise((done) => (socket.onopen = done));
  const waiting = new Map();
  let lastId = 0;
  socket.onmessage = ({ data }) => {
    const { id, error, result } = JSON.parse(data);
    const call = waiting.get(id);
    waiting.delete(id);
    if (call) {
      error ? call.fail(new Error(error.message)) : call.done(result);
    }
  };
  const send = (method, params = {}, sessionId) =>
    new Promise((done, fail) => {
      const id = ++lastId;
      waiting.set(id, { done, fail });
      socket.send(JSON.stringify({ id, method, params, sessionId }));
      setTimeout(() => waiting.delete(id) && fail(new Error(`${method} 응답 없음`)), 8000);
    });

  const open = async (url, newWindow = false) => {
    const { targetId } = await send("Target.createTarget", { url, newWindow });
    const { sessionId } = await send("Target.attachToTarget", { targetId, flatten: true });
    const run = async (work, argument) => {
      const expression = `(${work})(${JSON.stringify(argument) ?? ""})`;
      const answer = await send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true }, sessionId);
      if (answer.exceptionDetails) {
        throw new Error(answer.exceptionDetails.exception?.description ?? "화면에서 실행 실패");
      }
      return answer.result.value;
    };
    const until = async (work, ms = 6000) => {
      for (const end = Date.now() + ms; Date.now() < end; await wait(40)) {
        if (await run(work).catch(() => false)) {
          return true;
        }
      }
      return false;
    };
    const type = async (selector, text) => {
      await run((target) => document.querySelector(target).focus(), selector);
      await send("Input.insertText", { text }, sessionId);
    };
    return {
      run,
      until,
      type,
      show: () => send("Target.activateTarget", { targetId }),
      close: () => send("Target.closeTarget", { targetId }),
      goto: async (next) => {
        await send("Page.navigate", { url: next }, sessionId);
        await wait(150);
      },
    };
  };
  const stop = async () => {
    const exited = new Promise((done) => child.once("exit", done));
    await send("Browser.close").catch(() => {});
    await Promise.race([exited, wait(10_000).then(() => child.kill())]);
    rmSync(profile, { recursive: true, force: true, maxRetries: 20, retryDelay: 200 });
  };
  return { open, stop, version: (await send("Browser.getVersion")).product };
}

// ---- 화면에서 볼 것

const listShown = () => document.querySelectorAll(".incidents tbody tr").length > 0;
const detailShown = () => document.querySelector(".state-label") !== null;
const connected = () => document.querySelector(".stream")?.textContent === "연결됨";
const loginShown = () => document.querySelector("#password") !== null;
const loginAnswered = () => document.querySelector(".incidents tbody tr, .login [role=alert]") !== null;
const loginResult = () => document.querySelector(".login [role=alert]")?.textContent ?? "로그인됨"; // LOGGED_IN과 같다. 화면 안에서 돌아 바깥 상수를 못 쓴다

const LOGGED_IN = "로그인됨";

async function login(tab) {
  await tab.until(loginShown);
  await tab.type("#username", "operator");
  await tab.type("#password", password);
  await tab.run(() => document.querySelector(".login .btn-primary").click());
  return (await tab.until(loginAnswered)) ? tab.run(loginResult) : "응답 없음";
}

/** 콘솔은 스트림이 연결되고 0.15초 뒤에 목록을 다시 읽는다. 그 요청이 다음 단계에 섞이지 않게 기다린다. */
async function settled(tab) {
  await tab.until(connected);
  await wait(400);
}

async function logout(tab) {
  await tab.run(() => document.querySelector(".app-header button").click());
  await wait(80);
  await tab.run(() => document.querySelector(".account-item").click());
  await tab.until(loginShown);
}

// ---- 시험

/** 앞 시험에서 닫은 탭의 스트림이 남아 있으면 쓸 수 있는 연결이 줄어든다. */
async function noStreams(state) {
  for (const end = Date.now() + 10_000; state.streams > 0; await wait(100)) {
    if (Date.now() > end) {
      throw new Error(`닫히지 않은 스트림 ${state.streams}개`);
    }
  }
}

/** 탭을 하나씩 새로 열어 앞에 둔다. 목록이 5초 안에 보이지 않으면 멈춘 것으로 센다. */
async function openTabs(chrome, { url, state }) {
  await noStreams(state);
  const tabs = [];
  const each = [];
  for (let number = 1; number <= TABS; number++) {
    const tab = await chrome.open(url);
    tabs.push(tab);
    const from = Date.now();
    await tab.show();
    const shown = await tab.until(listShown, 5000);
    const ms = Date.now() - from;
    await wait(500); // 뒤로 간 탭의 스트림이 닫힐 시간
    each.push({ number, listShown: shown, ms, openStreams: state.streams });
  }
  for (const tab of tabs) {
    await tab.close();
  }
  await wait(500);
  return { opened: TABS, listShown: each.filter((tab) => tab.listShown).length, each };
}

/** 탭 하나에서 주소를 바꿔 목록과 상세를 오간다. 열리지 않으면 거기서 멈춘다. */
async function moveByAddress(chrome, { url, state }) {
  await noStreams(state);
  const tab = await chrome.open(url);
  await tab.show();
  await tab.until(listShown);
  const incident = await tab.run(async () => (await (await fetch("/api/incidents")).json()).incidents[0].id);
  let opened = 0;
  while (opened < MOVES) {
    const detail = opened % 2 === 0;
    // 연결이 모자라면 이동 명령부터 답이 없다. 이것도 멈춘 것으로 센다.
    const moved = await tab.goto(detail ? `${url}/?incident=${incident}` : url).then(
      () => true,
      () => false,
    );
    if (!moved || !(await tab.until(detail ? detailShown : listShown, 2500))) {
      break;
    }
    opened++;
  }
  const openStreams = state.streams;
  await tab.close();
  await wait(500);
  return { tries: MOVES, opened, openStreams };
}

/** 뒤에 있던 탭이 돌아와 로그인 화면으로 바뀌면 그 자리에서 로그인한다. 세션은 end가 끝낸다. */
async function loginAfterReturn(chrome, { url, state }, end) {
  const tries = [];
  const front = await chrome.open(url);
  await front.show();
  await front.until(listShown);
  for (let i = 0; i < LOGINS; i++) {
    const back = await chrome.open(url);
    await back.show();
    await settled(back);
    await front.show();
    await settled(front);
    await end(front);
    await wait(200);

    const from = Date.now();
    state.log.length = 0;
    await back.show();
    await back.until(loginShown);
    await wait(300);
    const answer = await login(back);
    tries.push({ answer, requests: requestsSince(state, from) });

    if (answer !== LOGGED_IN) {
      await back.goto(url);
      await login(back);
    }
    await back.close();
    await front.show();
    await front.goto(url);
    await front.until(listShown);
  }
  await front.close();
  await wait(500);
  return summary(tries);
}

/** 창 두 개를 나란히 보이게 두고 한쪽에서 로그아웃한 뒤, 옆 창도 로그인 화면이 되고 나서 다시 로그인한다. */
async function loginSideBySide(chrome, { url, state }) {
  const tries = [];
  for (let i = 0; i < LOGINS; i++) {
    const left = await chrome.open(url, true);
    await settled(left);
    const right = await chrome.open(url, true);
    await settled(right);
    const visible = [await left.run(() => document.visibilityState), await right.run(() => document.visibilityState)];
    if (visible.some((value) => value !== "visible")) {
      throw new Error("창 두 개가 모두 보이지 않는다.");
    }
    const from = Date.now();
    state.log.length = 0;
    await logout(left);
    await right.until(loginShown);
    await wait(300);
    const answer = await login(left);
    tries.push({ answer, requests: requestsSince(state, from) });
    if (answer !== LOGGED_IN) {
      await left.goto(url);
      await login(left);
    }
    await right.close();
    await left.close();
    await wait(300);
  }
  return summary(tries);
}

/** 세션 요청과 스트림 요청을 보낸 순서대로 적는다. "보낸 세션 → 응답 코드, 새로 받은 세션"이다. */
function requestsSince(state, from) {
  return state.log
    .filter(({ path }) => path === "/api/session" || path === STREAM)
    .map(({ at, method, path, background, sent, status, given }) => {
      const what = `${method} ${path}${background ? " (배경)" : ""}`;
      return `${at - from}ms ${what}: ${sent ?? "없음"} → ${status ?? "응답 없음"}${given ? `, ${given}` : ""}`;
    });
}

function summary(tries) {
  return { tried: tries.length, loggedIn: tries.filter(({ answer }) => answer === LOGGED_IN).length, tries };
}

const endBySession = (tab) =>
  tab.run(async () => {
    const { csrf } = await (await fetch("/api/session")).json();
    await fetch("/api/session", { method: "DELETE", headers: { [csrf.header]: csrf.token } });
  });

/** 서버와 Chrome을 새로 띄우고 로그인한 다음 시험을 돌린다. */
async function inChrome(out, work) {
  const server = await serve(out);
  const chrome = await startChrome();
  try {
    const first = await chrome.open(server.url);
    await first.show();
    const answer = await login(first);
    if (answer !== LOGGED_IN) {
      throw new Error(`처음 로그인 실패: ${answer}`);
    }
    await first.close();
    await wait(300);
    return { ...(await work(chrome, server)), browser: chrome.version };
  } finally {
    await chrome.stop();
    server.stop();
  }
}

/** 연결이 모자라 멈추는 시험(tabs, moves)은 뒤의 시험에 영향을 주므로 각 Chrome의 맨 끝에 둔다. */
async function measure(variant, out) {
  const [{ browser, ...first }, { browser: _, ...second }] = await Promise.all([
    inChrome(out, async (chrome, server) => ({
      loginSideBySide: await loginSideBySide(chrome, server),
      tabs: await openTabs(chrome, server),
    })),
    inChrome(out, async (chrome, server) => ({
      loginAfterLogoutInAnotherTab: await loginAfterReturn(chrome, server, logout),
      loginAfterSessionEnded: await loginAfterReturn(chrome, server, endBySession),
      moves: await moveByAddress(chrome, server),
    })),
  ]);
  writeFileSync(join(results, `${variant}.json`), `${JSON.stringify({ variant, ...first, ...second }, null, 2)}\n`);
  return browser;
}

try {
  const outs = await Promise.all(VARIANTS.map(build));
  // 서버와 Chrome이 따로라 서로 연결이나 세션을 나눠 쓰지 않는다.
  const browsers = await Promise.all(VARIANTS.map((variant, i) => measure(variant, outs[i])));
  const env = {
    kind: "local-probe",
    note: "한 PC에서 한 번 돌린 동작 확인. 성능 수치로 쓰지 않는다.",
    date: new Date().toLocaleDateString("sv"),
    os: `${process.platform} ${release()}`,
    node: process.version,
    browser: browsers[0],
    base: BASE,
  };
  writeFileSync(join(results, "env.json"), `${JSON.stringify(env, null, 2)}\n`);
} finally {
  rmSync(join(HERE, "build"), { recursive: true, force: true });
}
