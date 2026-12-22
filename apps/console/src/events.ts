"use client";

import { useEffect, useRef, useState } from "react";
import { getSession } from "@/api";

export type StreamStatus = "connecting" | "live" | "reconnecting";

const RETRY_MS = 3000;
const MAX_RETRY_MS = 60_000;

/**
 * 사건 전이 스트림(SSE). 규칙은 docs/design/incident-events.md를 따른다.
 *
 * - 연결해서 ready를 받은 뒤에 화면을 REST로 채운다(onChange). 순서를 바꾸면 그 사이에 끝난 전이를 놓칠 수 있다.
 * - 전이를 받으면 onChange를 부른다. 화면은 이벤트 내용을 쓰지 않고 REST로 다시 읽는다. 그래서 같은 전이를 두 번 받거나 순서가 바뀌어도 화면은 같다.
 * - ready의 위치가 이어 가려던 위치와 다르면(DB를 다시 만든 경우 등) 화면 전체를 다시 읽는다.
 * - 브라우저가 다시 연결하지 않고 닫으면(200이 아닌 응답) 세션을 확인한다. 로그인이 끝났으면 onSessionEnded, 아니면 마지막 위치로 새로 연결한다.
 *   기다리는 시간은 3초에서 두 배씩 늘려 60초까지 둔다. 서버가 계속 오류를 내는 동안 요청을 몰아 보내지 않게 한다. ready를 받으면 3초로 되돌린다.
 */
export function useIncidentEvents(onChange: () => void, onSessionEnded: () => void): StreamStatus {
  const [status, setStatus] = useState<StreamStatus>("connecting");
  const handlers = useRef({ onChange, onSessionEnded });

  useEffect(() => {
    handlers.current = { onChange, onSessionEnded };
  });

  useEffect(() => {
    let source: EventSource | undefined;
    let retry: ReturnType<typeof setTimeout> | undefined;
    let lastEventId: string | undefined;
    // 서버가 이어서 보내 주리라 기대하는 위치. 처음 연결하면 없다.
    let resumeFrom: string | undefined;
    let stopped = false;
    let delay = RETRY_MS;

    const retryLater = () => {
      retry = setTimeout(connect, delay);
      delay = Math.min(delay * 2, MAX_RETRY_MS);
    };

    const connect = () => {
      resumeFrom = lastEventId;
      const url =
        lastEventId === undefined
          ? "/api/incidents/events"
          : `/api/incidents/events?lastEventId=${encodeURIComponent(lastEventId)}`;
      const current = new EventSource(url);
      source = current;
      current.addEventListener("ready", (event) => {
        lastEventId = (event as MessageEvent<string>).data;
        delay = RETRY_MS;
        setStatus("live");
        if (resumeFrom === undefined || lastEventId !== resumeFrom) {
          handlers.current.onChange();
        }
      });
      current.addEventListener("incident-transition", (event) => {
        lastEventId = (event as MessageEvent<string>).lastEventId;
        handlers.current.onChange();
      });
      current.onerror = () => {
        setStatus("reconnecting");
        if (current.readyState !== EventSource.CLOSED) {
          // 브라우저가 Last-Event-ID 헤더로 다시 연결한다.
          resumeFrom = lastEventId;
          return;
        }
        current.close();
        getSession(true).then(
          (session) => {
            if (stopped) {
              return;
            }
            if (!session.user) {
              handlers.current.onSessionEnded();
              return;
            }
            // 스트림이 없는 동안에도 화면은 지금 상태를 보여 준다.
            handlers.current.onChange();
            retryLater();
          },
          () => {
            if (!stopped) {
              retryLater();
            }
          },
        );
      };
    };

    connect();
    return () => {
      stopped = true;
      source?.close();
      clearTimeout(retry);
    };
  }, []);

  return status;
}
