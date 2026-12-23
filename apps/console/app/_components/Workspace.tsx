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
import { DetailBar } from "./DetailBar";
import { IncidentDetailView } from "./IncidentDetailView";
import { IncidentListView, incidentPath } from "./IncidentListView";
import { type Conditions, noConditions } from "@/conditions";
import { type StreamStatus, useIncidentEvents } from "@/events";
import { roleLabel } from "@/labels";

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
  const [conditions, setConditions] = useState<Conditions>(noConditions);
  const [now, setNow] = useState(() => Date.now());
  // 상세에서 이전·다음으로 넘길 순서. 사건을 열 때 표에 보이던 순서로 고정한다.
  // 승인하면 그 사건이 목록 맨 위로 가거나 조건에서 벗어나므로, 지금 목록을 따라가면 넘기는 도중에 순서가 바뀐다.
  // 주소로 바로 들어왔으면 처음 읽은 목록의 순서를 쓴다.
  const [order, setOrder] = useState<string[]>();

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
          setOrder((order) => order ?? data.incidents.map(({ id }) => id));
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

  // 목록과 상세는 창 전체가 스크롤된다. 상세는 처음부터 보여 주고, 목록으로 돌아오면 보던 자리로 되돌린다.
  // 초점은 마지막에 본 사건에 두고, 그 사건이 표에 없으면 본문에 둔다. 그 행이 화면 밖이면 보일 만큼만 움직인다.
  const main = useRef<HTMLElement>(null);
  const listScroll = useRef(0);
  const lastOpened = useRef<string>(undefined);
  // 뒤로 가기로 돌아오면 브라우저도 스크롤을 되돌리는데, 아래에서 옮긴 뒤에 덮어써서 마지막에 본 행이 화면 밖에 남는다.
  useEffect(() => {
    history.scrollRestoration = "manual";
  }, []);
  useEffect(() => {
    if (!selected) {
      window.scrollTo(0, listScroll.current);
      if (lastOpened.current !== undefined) {
        const link = document.getElementById(`incident-${lastOpened.current}`);
        (link ?? main.current)?.focus({ preventScroll: true });
        link?.closest("tr")?.scrollIntoView({ block: "nearest" });
      }
      return;
    }
    lastOpened.current = selected;
    loadDetail(selected);
    window.scrollTo(0, 0);
    // 누른 행이 사라져 초점을 잃었을 때만 옮긴다. 이전·다음 버튼은 초점을 그대로 둔다.
    if (document.activeElement === document.body) {
      main.current?.focus({ preventScroll: true });
    }
  }, [selected, loadDetail]);

  // "n분 전"을 맞춘다. 서버를 부르지 않는다(세션 유휴 시간을 늘리지 않게).
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), 30_000);
    return () => clearInterval(timer);
  }, []);

  const open = (id: string, order: string[]) => {
    listScroll.current = window.scrollY;
    setOrder(order);
    router.push(incidentPath(id), { scroll: false });
  };
  // 넘긴 사건을 방문 기록에 쌓지 않는다. 브라우저의 뒤로 가기가 바로 목록으로 간다.
  const move = (id: string) => router.replace(incidentPath(id), { scroll: false });
  const back = () => router.push("/", { scroll: false });
  const showWaiting = () => {
    // 다른 목록을 보여 주므로 보던 자리와 사건으로 되돌리지 않는다. 빈 ID는 표에 없어서 초점이 본문으로 간다.
    listScroll.current = 0;
    lastOpened.current = "";
    // 막대의 건수는 다른 조건과 상관없이 센다. 다른 조건을 남겨 두면 표에 그만큼 나오지 않는다.
    setConditions({ ...noConditions, state: "approval" });
    back();
  };

  // 누른 버튼이 사라지므로 초점을 본문으로 옮긴다. 다음 Tab이 검색칸이다.
  const resetConditions = () => {
    setConditions(noConditions);
    main.current?.focus({ preventScroll: true });
  };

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
      <main className="workspace" ref={main} tabIndex={-1}>
        {!selected && (
          <IncidentListView
            list={list}
            failed={listFailed}
            conditions={conditions}
            onConditions={setConditions}
            onResetConditions={resetConditions}
            onOpen={open}
            now={now}
            onRetry={() => loadList()}
          />
        )}
        {selected && (
          <DetailBar
            order={order ?? []}
            current={selected}
            waiting={list?.incidents.filter(({ state }) => state === "VALIDATED").length}
            listFailed={listFailed}
            onList={back}
            onWaiting={showWaiting}
            onMove={move}
          />
        )}
        {selected && !shown && <p className="loading">불러오는 중</p>}
        {shown?.missing && (
          <div className="empty">
            <strong>사건을 찾을 수 없습니다</strong>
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
            onDecided={refresh}
            onSessionEnded={onSessionEnded}
          />
        )}
      </main>
    </>
  );
}
