"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { getSession, type Session } from "@/api";
import { LoginScreen } from "./LoginScreen";
import { Workspace } from "./Workspace";

type Loaded = { session: Session } | { failed: true };

/** 로그인 상태에 따라 로그인 화면이나 작업 화면을 보여 준다. 권한 판단은 모두 control-plane이 한다. */
export function Console() {
  const [loaded, setLoaded] = useState<Loaded>();
  const loads = useRef(0);

  /** 로그인 상태면 true. */
  const load = useCallback(() => {
    loads.current++;
    return getSession().then(
      (session) => {
        setLoaded({ session });
        return Boolean(session.user);
      },
      () => {
        setLoaded({ failed: true });
        return false;
      },
    );
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  // 가려진 동안 다른 탭에서 로그아웃하거나 다른 계정으로 로그인했을 수 있다. 다시 보일 때 계정과 CSRF 토큰을 맞춘다.
  // 읽지 못하면 지금 화면을 둔다. 연결이 끊긴 것은 이벤트 스트림이 알린다.
  useEffect(() => {
    const check = () => {
      if (document.visibilityState !== "visible") {
        return;
      }
      const seen = ++loads.current;
      getSession(true).then(
        (session) => {
          // 그 사이 세션을 다시 읽었으면 그 결과가 더 새것이다.
          if (seen === loads.current) {
            setLoaded({ session });
          }
        },
        () => {},
      );
    };
    document.addEventListener("visibilitychange", check);
    return () => document.removeEventListener("visibilitychange", check);
  }, []);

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
    return <LoginScreen onLoggedIn={load} />;
  }
  // 로그인할 때마다 화면 상태를 새로 시작한다.
  return <Workspace key={session.user.id} user={session.user} csrf={session.csrf} onSessionEnded={load} />;
}
