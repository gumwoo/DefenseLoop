"use client";

import { useState } from "react";
import { type Csrf, type Decision, decide } from "@/api";

const MAX_REASON = 1000;

type Props = {
  csrf: Csrf;
  planId: string;
  /** 검증한 뒤 대상 자산이 바뀌었다. 서버가 승인을 거절하므로 반려만 받는다. */
  targetChanged: boolean;
  onDecided: () => void;
  onSessionEnded: () => void;
};

const failures: Record<number, string> = {
  400: "사유는 1,000자까지 입력할 수 있습니다.",
  403: "결정 권한이 없거나 세션이 바뀌었습니다. 페이지를 새로 고치세요.",
  404: "대응안이 새 분석 결과로 바뀌었습니다. 새 대응안을 확인하세요.",
  409: "이미 결정됐거나 지금은 결정할 수 없는 대응안입니다. 최신 상태를 다시 불러왔습니다.",
};

/** 승인·반려. 사유는 감사 기록에 남으므로 둘 다 사유를 받는다. */
export function DecisionForm({ csrf, planId, targetChanged, onDecided, onSessionEnded }: Props) {
  const [reason, setReason] = useState("");
  const [sending, setSending] = useState<Decision>();
  const [message, setMessage] = useState<string>();

  const send = async (decision: Decision) => {
    if (reason.trim() === "") {
      setMessage("사유를 입력하세요.");
      return;
    }
    setSending(decision);
    setMessage(undefined);
    let status: number;
    try {
      status = await decide(csrf, planId, decision, reason);
    } catch {
      setSending(undefined);
      setMessage("서버에 보내지 못했습니다. 연결을 확인하고 다시 시도하세요.");
      return;
    }
    if (status === 401) {
      onSessionEnded();
      return;
    }
    if (status !== 204) {
      setSending(undefined);
      setMessage(failures[status] ?? `처리하지 못했습니다(응답 ${status}). 다시 시도하세요.`);
    }
    // 성공이든 409·404든 최신 상태를 다시 읽는다. 성공하면 다시 읽은 상태가 이 양식을 없애므로 그때까지 버튼을 꺼 둔다.
    onDecided();
  };

  return (
    <div className="field">
      <label htmlFor="decision-reason">
        결정 사유 <span className="hint">감사 로그에 기록됨</span>
      </label>
      <textarea
        id="decision-reason"
        className="input"
        maxLength={MAX_REASON}
        value={reason}
        onChange={(event) => setReason(event.target.value)}
        aria-describedby="decision-hint"
        placeholder="예: 근거 로그와 대상 규칙 세트를 확인함"
      />
      <span id="decision-hint" className="hint num">
        {reason.length.toLocaleString("ko-KR")}/{MAX_REASON.toLocaleString("ko-KR")}자
      </span>
      {message && (
        <p className="notice notice-error" role="alert">
          {message}
        </p>
      )}
      <div className="actions">
        <button
          type="button"
          className="btn btn-primary"
          disabled={sending !== undefined || targetChanged}
          onClick={() => send("approve")}
        >
          {sending === "approve" ? "승인 중" : "승인"}
        </button>
        <button
          type="button"
          className="btn btn-secondary"
          disabled={sending !== undefined}
          onClick={() => send("reject")}
        >
          {sending === "reject" ? "반려 중" : "반려"}
        </button>
      </div>
    </div>
  );
}
