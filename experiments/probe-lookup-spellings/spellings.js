// 같은 조회를 다르게 쓴 요청을 만들어 Juice Shop에 보내고, 가입된 이메일로 알아듣고 답한 것만 출력한다. 실행 방법은 README.md에 있다.
const net = require("net");

const [seedText, countText, mode] = process.argv.slice(2);
let seed = Number(seedText);
const count = Number(countText);

// mulberry32. 씨앗이 같으면 같은 요청을 만든다.
function random(n) {
  seed = (seed + 0x6d2b79f5) | 0;
  let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
  t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
  return ((t ^ (t >>> 14)) >>> 0) % n;
}
const pick = (list) => list[random(list.length)];
const oneIn = (n) => random(n) === 0;

const EMAIL = "admin%40juice-sh.op";
// prettier-ignore
const NAMES = ["email", "email[]", "email[0]", "[email]", "[email][]", "%5Bemail%5D", "email%5B%5D", "email%5b0%5d", "[email][0]", "email[0][]", "[][email]", "email[][]", "[[email]]", "[email", "email]", "email.0", "[email]email", "email[email]", "%65mail", "%65mail[]", "[%65mail]", "%5B%65mail%5D"];
// prettier-ignore
const JUNK = ["%ff", "%zz", "%", "%5", "%00", "%20", "+", ".", "x", "[]", "%5B%5D", "[0]", "[x]", "]", "[", "%5D", "%5B", "%C0%80", "%EF%BF%BD", "%C3%BF", "%ED%A0%80", "\\", "#", ";", "%26", "%3D", "\u00e9", "\uFEFF"];
// prettier-ignore
const OTHERS = ["a=1", "a=%zz", "", "&", "email", "=", "a[]=1", "a=1;b=2", "__proto__[email]=x", "a]=1", "%5D=1", "x=[email]=1"];
// prettier-ignore
const SLASHES = ["/", "/", "/", "//", "\\", "/./", "/x/../", "%2f", "/%2e/", "\\\\", "/\\"];
// prettier-ignore
const HOSTS = ["", "", "", "http://a.b", "HTTP://a.b:80", "http:\\\\a.b", "http://u@a.b", "//a.b", "x:", "http:"];
const ENDS = ["", "", "", "/", "//", "\\", "/.", ";a", "%20", ".", "?", "%00", "#"];
const SEGMENTS = ["rest", "user", "security-question"];

const encoded = (char) => "%" + char.charCodeAt(0).toString(16).padStart(2, "0");
const respelled = (text, n) =>
  [...text].map((c) => (oneIn(n) ? pick([encoded(c), encoded(c).toUpperCase(), c.toUpperCase()]) : c)).join("");

function name() {
  let text = oneIn(3) ? respelled(pick(NAMES), 6) : pick(NAMES);
  for (let left = random(3); left > 0; left--) {
    const at = oneIn(2) ? random(text.length + 1) : text.length;
    text = text.slice(0, at) + pick(JUNK) + text.slice(at);
  }
  return text;
}

function query() {
  const pairs = [name() + (oneIn(8) ? pick(["==", "%3D=", ""]) : "=") + EMAIL];
  while (oneIn(3)) {
    pairs.splice(random(pairs.length + 1), 0, pick(OTHERS));
  }
  return pairs.join(oneIn(5) ? pick(["&&", ";"]) : "&") + (oneIn(6) ? "#" : "");
}

function path() {
  if (oneIn(2)) {
    return "/" + SEGMENTS.join("/");
  }
  const segments = SEGMENTS.map((segment) => (oneIn(3) ? respelled(segment, 9) : segment));
  return pick(HOSTS) + pick(SLASHES) + segments.join(pick(SLASHES)) + pick(ENDS);
}

// several: 이메일 셋을 늘 같은 순서로 쓰고 이름만 바꾼다. 앱은 그 가운데 email로 읽은 것 하나만 조회한다.
const PEOPLE = ["admin%40juice-sh.op", "jim%40juice-sh.op", "bender%40juice-sh.op"];
const REAL = ["email", "email[]", "[email]", "%65mail"];
const FAKE = ["%65mail", "%65mail[]", "[%65mail]", "e%6dail[0]", "email"];
const TAIL = ["%ff", "%zz", "%", "%+1", "%-1", "%5D=%00", "%C3%A9", "=x%5D", ".", "x", "%00"];
// prettier-ignore
const FRONTS = ["", "", "", "", "/", "http://", "http://a.b", "http:///\\x", "x:///\\u@h", "/\\u@h", "//\\u@h", "https:///\\"];

function severalPeople() {
  const names = PEOPLE.map(() => (oneIn(3) ? pick(REAL) : pick(FAKE) + pick(TAIL)));
  const pairs = PEOPLE.map((person, i) => names[i] + "=" + person);
  return `GET ${pick(FRONTS)}/${SEGMENTS.join("/")}?${pairs.join("&")}${oneIn(4) ? "#" : ""}`;
}

const requests = new Set();
while (requests.size < count) {
  const request = mode === "several" ? severalPeople() : (oneIn(7) ? "HEAD " : "GET ") + path() + "?" + query();
  requests.add(request);
}

/** 가입된 이메일이면 본문에 질문이 있고, 아니면 {}다. HEAD는 본문이 없어 길이로 가린다. */
function understood(request, response) {
  if (request.startsWith("HEAD")) {
    const length = /content-length: (\d+)/i.exec(response);
    return /^HTTP\/1.1 200/.test(response) && /application\/json/i.test(response) && length?.[1] > 2;
  }
  return response.includes('"question":{');
}

// 라이브러리를 거치면 주소를 고쳐 쓰므로 소켓에 바로 쓴다.
const send = (request) =>
  new Promise((resolve) => {
    const socket = net.connect(3000, "127.0.0.1", () =>
      socket.write(`${request} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n`),
    );
    let response = "";
    socket.setTimeout(10_000, () => socket.destroy());
    socket.on("data", (data) => (response += data));
    socket.on("error", () => {});
    socket.on("close", () => resolve(response));
  });

async function main() {
  const left = [...requests];
  let unanswered = 0;
  await Promise.all(
    Array.from({ length: 8 }, async () => {
      while (left.length > 0) {
        const request = left.pop();
        const response = await send(request);
        if (!response) unanswered++;
        if (!understood(request, response)) continue;
        // 사람마다 질문의 번호가 다르다.
        const question = mode === "several" ? /"question":\{"id":(\d+)/.exec(response)[1] + " " : "";
        console.log(question + request);
      }
    }),
  );
  console.error(JSON.stringify({ seed: Number(seedText), sent: requests.size, noResponse: unanswered }));
}
main();
