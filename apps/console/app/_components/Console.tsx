"use client";

import { useCallback, useEffect, useState } from "react";
import { getSession, type Session } from "@/api";
import { LoginScreen } from "./LoginScreen";
import { Workspace } from "./Workspace";

type Loaded = { session: Session } | { failed: true };

/** 로그인 상태에 따라 로그인 화면이나 작업 화면을 보여 준다. 권한 판단은 모두 control-plane이 한다. */
export function Console() {
  const [loaded, setLoaded] = useState<Loaded>();

  /** 로그인 상태면 true. */
  const load = useCallback(
    () =>
      getSession().then(
        (session) => {
          setLoaded({ session });
          return Boolean(session.user);
        },
        () => {
          setLoaded({ failed: true });
          return false;
        },
      ),
    [],
  );

  useEffect(() => {
    void load();
  }, [load]);

  if (loaded === undefined) {
    return <p className="loading">불러오는 중</p>;
  }
  if ("failed" in loaded) {
    return (
      <div className="login">
        <div className="empty" role="alert">
          <strong>콘솔 서버에 연결하지 못했습니다</strong>
          <span>control-plane이 실행 중인지 확인한 뒤 다시 시도하세요.</span>
          <button type="button" className="btn btn-secondary back" onClick={() => void load()}>
            다시 시도
          </button>
        </div>
      </div>
    );
  }
  const { session } = loaded;
  if (!session.user) {
    return <LoginScreen csrf={session.csrf} onLoggedIn={load} />;
  }
  // 로그인할 때마다 화면 상태를 새로 시작한다.
  return <Workspace key={session.user.id} user={session.user} csrf={session.csrf} onSessionEnded={load} />;
}
