// PreToolUse(Edit|Write): 사람이 손으로 고치면 안 되는 파일의 편집을 막는다.
import { existsSync, readFileSync } from "node:fs";
import { basename, relative, resolve } from "node:path";

const input = JSON.parse(readFileSync(0, "utf8"));
const filePath = input.tool_input?.file_path;
if (!filePath) process.exit(0);

const projectDir = process.env.CLAUDE_PROJECT_DIR ?? input.cwd ?? process.cwd();
const rel = relative(projectDir, resolve(projectDir, filePath)).replaceAll("\\", "/");
const name = basename(rel);

function block(reason) {
  process.stderr.write(`${rel}: ${reason}\n`);
  process.exit(2);
}

if (rel.split("/").includes("generated")) {
  block("생성 코드다. contracts/를 고치고 `just gen`으로 다시 만든다.");
}
if (name.startsWith(".env") && name !== ".env.example") {
  block("환경 변수 파일은 편집하지 않는다. 필요한 키는 .env.example에 적는다.");
}
if (rel.includes("/db/migration/") && existsSync(resolve(projectDir, rel))) {
  block("이미 있는 마이그레이션은 고치지 않는다. 새 버전 파일을 추가한다.");
}
