// PostToolUse(Edit|Write): 방금 고친 파일 하나에 해당 언어 포매터를 돌린다. 실패해도 막지 않는다.
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { extname, relative, resolve } from "node:path";

const input = JSON.parse(readFileSync(0, "utf8"));
const filePath = input.tool_input?.file_path;
if (!filePath) process.exit(0);

const projectDir = process.env.CLAUDE_PROJECT_DIR ?? input.cwd ?? process.cwd();
const absolute = resolve(projectDir, filePath);
const rel = relative(projectDir, absolute).replaceAll("\\", "/");
const ext = extname(rel);
const agentDir = "services/agent/";
const controlPlaneDir = "services/control-plane/";

function run(command, args, cwd = projectDir) {
  try {
    execFileSync(command, args, { cwd, stdio: "ignore" });
  } catch {
    // 포맷 실패는 just fmt-check와 CI가 잡는다.
  }
}

if (ext === ".py" && rel.startsWith(agentDir)) {
  run("uv", ["run", "ruff", "format", rel.slice(agentDir.length)], resolve(projectDir, agentDir));
} else if (ext === ".java" && rel.startsWith(controlPlaneDir)) {
  const gradleArgs = ["spotlessApply", "-q", `-PspotlessIdeHook=${absolute}`];
  const cwd = resolve(projectDir, controlPlaneDir);
  if (process.platform === "win32") run("cmd.exe", ["/d", "/c", ".\\gradlew.bat", ...gradleArgs], cwd);
  else run("./gradlew", gradleArgs, cwd);
} else if ([".ts", ".tsx", ".js", ".mjs", ".json", ".md", ".yml", ".yaml", ".css"].includes(ext)) {
  const prettier = resolve(projectDir, "node_modules/prettier/bin/prettier.cjs");
  run(process.execPath, [prettier, "--write", "--ignore-unknown", "--log-level", "silent", rel]);
}
