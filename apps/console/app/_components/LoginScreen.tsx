"use client";

import { type FormEvent, useState } from "react";
import { type Csrf, login } from "@/api";

export function LoginScreen({ csrf, onLoggedIn }: { csrf: Csrf; onLoggedIn: () => Promise<boolean> }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [sending, setSending] = useState(false);
  const [error, setError] = useState<string>();

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    setSending(true);
    setError(undefined);
    try {
      if (await login(csrf, username, password)) {
        // 로그인하면 세션과 CSRF 토큰이 바뀐다. 세션을 다시 읽는다. 로그인 상태면 이 화면은 사라진다.
        if (await onLoggedIn()) {
          return;
        }
        setError("로그인은 됐지만 세션을 확인하지 못했습니다. 브라우저가 쿠키를 막고 있는지 확인하세요.");
      }
      setError("아이디 또는 비밀번호가 올바르지 않습니다.");
    } catch {
      setError("로그인하지 못했습니다. 페이지를 새로 고친 뒤 다시 시도하세요.");
    }
    setSending(false);
  };

  return (
    <main className="login">
      <form onSubmit={submit} aria-describedby={error ? "login-error" : undefined}>
        <h1>DefenseLoop 콘솔</h1>
        <div className="field">
          <label htmlFor="username">아이디</label>
          <input
            id="username"
            className="input"
            autoComplete="username"
            autoCapitalize="none"
            spellCheck={false}
            required
            value={username}
            onChange={(event) => setUsername(event.target.value)}
          />
        </div>
        <div className="field">
          <label htmlFor="password">비밀번호</label>
          <input
            id="password"
            className="input"
            type="password"
            autoComplete="current-password"
            required
            value={password}
            onChange={(event) => setPassword(event.target.value)}
          />
        </div>
        {error && (
          <p id="login-error" className="notice notice-error" role="alert">
            {error}
          </p>
        )}
        <button type="submit" className="btn btn-primary" disabled={sending}>
          {sending ? "로그인 중" : "로그인"}
        </button>
      </form>
    </main>
  );
}
