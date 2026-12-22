"use client";

import { useRouter, useSearchParams } from "next/navigation";
import { useCallback, useEffect, useRef, useState } from "react";
import {
  ApiError,
  type Csrf,
  getIncident,
  getIncidents,
  type IncidentDetail,
  type IncidentList,
  logout,
  type User,
} from "@/api";
import { AccountMenu } from "./AccountMenu";
import { IncidentDetailView } from "./IncidentDetailView";
import { IncidentListPane } from "./IncidentListPane";
import { type StreamStatus, useIncidentEvents } from "@/events";
import { type Filter, roleLabel } from "@/labels";

type Detail = { id: string; data?: IncidentDetail; missing?: boolean; failed?: boolean };

const streamText: Record<StreamStatus, string> = {
  connecting: "연결하는 중",
  live: "연결됨",
  reconnecting: "다시 연결하는 중",
};

/** 로그인한 뒤의 화면. 사건 목록과 상세를 REST로 읽고, 전이 이벤트를 받으면 다시 읽는다. */
export function Workspace({ user, csrf, onSessionEnded }: { user: User; csrf: Csrf; onSessionEnded: () => void }) {
  const router = useRouter();
  const selected = useSearchParams().get("incident") ?? undefined;
  const [list, setList] = useState<IncidentList>();
  const [listFailed, setListFailed] = useState(false);
  const [detail, setDetail] = useState<Detail>();
  const [filter, setFilter] = useState<Filter>("all");
  const [now, setNow] = useState(() => Date.now());

  const failed = useCallback(
    (error: unknown) => {
      if (error instanceof ApiError && error.status === 401) {
        onSessionEnded();
      }
    },
    [onSessionEnded],
  );

  // 요청이 겹치면 응답이 보낸 순서대로 온다는 보장이 없다. 마지막에 보낸 요청의 응답만 쓴다.
  const listRequest = useRef(0);
  const detailRequest = useRef(0);

  // background: 사람이 하지 않은 요청(src/api.ts의 BACKGROUND)
  const loadList = useCallback(
    (background = false) => {
      const request = ++listRequest.current;
      getIncidents(background).then(
        (data) => {
          if (request !== listRequest.current) {
            return;
          }
          setList(data);
          setListFailed(false);
          setNow(Date.now());
        },
        (error) => {
          if (request !== listRequest.current) {
            return;
          }
          failed(error);
          setListFailed(true);
        },
      );
    },
    [failed],
  );

  const loadDetail = useCallback(
    (id: string, background = false) => {
      const request = ++detailRequest.current;
      getIncident(id, background).then(
        (data) => {
          if (request === detailRequest.current) {
            setDetail({ id, data });
          }
        },
        (error) => {
          if (request !== detailRequest.current) {
            return;
          }
          // 400은 사건 ID 형식이 아닌 주소다. 다시 시도해도 같다.
          if (error instanceof ApiError && (error.status === 404 || error.status === 400)) {
            setDetail({ id, missing: true });
            return;
          }
          failed(error);
          setDetail({ id, failed: true });
        },
      );
    },
    [failed],
  );

  // 이벤트가 몰려 와도 한 번만 다시 읽는다.
  const selectedNow = useRef(selected);
  const pending = useRef<ReturnType<typeof setTimeout>>(undefined);
  useEffect(() => {
    selectedNow.current = selected;
  });
  const refresh = useCallback(() => {
    clearTimeout(pending.current);
    pending.current = setTimeout(() => {
      loadList(true);
      if (selectedNow.current) {
        loadDetail(selectedNow.current, true);
      }
    }, 150);
  }, [loadList, loadDetail]);
  useEffect(() => () => clearTimeout(pending.current), []);

  const stream = useIncidentEvents(refresh, onSessionEnded);

  // 다른 사건을 고르면 상세를 처음부터 보여 준다. 좁은 화면은 창 전체가 스크롤되므로, 목록으로 돌아오면 보던 자리로 되돌린다.
  const detailPane = useRef<HTMLDivElement>(null);
  const listScroll = useRef(0);
  useEffect(() => {
    if (!selected) {
      window.scrollTo(0, listScroll.current);
      return;
    }
    loadDetail(selected);
    detailPane.current?.scrollTo(0, 0);
    window.scrollTo(0, 0);
  }, [selected, loadDetail]);

  // "n분 전"을 맞춘다. 서버를 부르지 않는다(세션 유휴 시간을 늘리지 않게).
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), 30_000);
    return () => clearInterval(timer);
  }, []);

  const select = (id: string) => {
    if (!selected) {
      listScroll.current = window.scrollY;
    }
    router.push(`/?incident=${encodeURIComponent(id)}`, { scroll: false });
  };
  const back = () => router.push("/", { scroll: false });

  const signOut = () => {
    logout(csrf).then(onSessionEnded, onSessionEnded);
  };

  const shown = detail && detail.id === selected ? detail : undefined;

  return (
    <>
      <header className="app-header">
        <span className="app-name">DefenseLoop</span>
        <span className="spacer" />
        <span className={stream === "live" ? "stream stream-live" : "stream"} role="status">
          {streamText[stream]}
        </span>
        <AccountMenu userId={user.id} roleText={roleLabel[user.role]} onSignOut={signOut} />
      </header>
      <main className="workspace" data-view={selected ? "detail" : "list"}>
        <IncidentListPane
          list={list}
          failed={listFailed}
          filter={filter}
          onFilter={setFilter}
          selected={selected}
          onSelect={select}
          now={now}
          onRetry={() => loadList()}
        />
        <div className="detail-pane" ref={detailPane}>
          {!selected && <p className="empty muted">목록에서 사건을 선택하세요.</p>}
          {selected && !shown && <p className="loading">불러오는 중</p>}
          {shown?.missing && (
            <div className="empty">
              <strong>사건을 찾을 수 없습니다</strong>
              <button type="button" className="btn btn-secondary back" onClick={back}>
                사건 목록
              </button>
            </div>
          )}
          {shown?.failed && (
            <div className="empty" role="alert">
              <strong>사건을 불러오지 못했습니다</strong>
              <button type="button" className="btn btn-secondary back" onClick={() => loadDetail(shown.id)}>
                다시 시도
              </button>
            </div>
          )}
          {shown?.data && (
            <IncidentDetailView
              detail={shown.data}
              role={user.role}
              csrf={csrf}
              onBack={back}
              onDecided={refresh}
              onSessionEnded={onSessionEnded}
            />
          )}
        </div>
      </main>
    </>
  );
}
