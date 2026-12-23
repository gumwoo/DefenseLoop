"use client";

import { useState } from "react";

const MAX_REASON = 1000;

type Props = {
  /** 첫 번째가 주 버튼이다. busyLabel은 보내는 동안의 버튼 이름이고, send는 응답 코드를 돌려준다. */
  actions: { label: string; busyLabel: string; disabled?: boolean; send: (reason: string) => Promise<number> }[];
  /** 응답 코드마다 보일 말. 400과 403은 양식이 정한다. */
  failures: Record<number, string>;
  placeholder: string;
  onDecided: () => void;
  onSessionEnded: () => void;
};

const commonFailures: Record<number, string> = {
  400: "사유는 1,000자까지 입력할 수 있습니다.",
  403: "결정 권한이 없거나 세션이 바뀌었습니다. 페이지를 새로 고치세요.",
};

/** 승인·반려와 사건 해결. 사유는 감사 기록에 남으므로 모두 사유를 받는다. */
export function DecisionForm({ actions, failures, placeholder, onDecided, onSessionEnded }: Props) {
  const [reason, setReason] = useState("");
  const [sending, setSending] = useState<string>();
  const [message, setMessage] = useState<string>();

  const submit = async ({ label, send }: Props["actions"][number]) => {
    if (reason.trim() === "") {
      setMessage("사유를 입력하세요.");
      return;
    }
    setSending(label);
    setMessage(undefined);
    let status: number;
    try {
      status = await send(reason);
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
      setMessage(failures[status] ?? commonFailures[status] ?? `처리하지 못했습니다(응답 ${status}). 다시 시도하세요.`);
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
        placeholder={placeholder}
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
        {actions.map((action, index) => (
          <button
            key={action.label}
            type="button"
            className={`btn ${index === 0 ? "btn-primary" : "btn-secondary"}`}
            disabled={sending !== undefined || action.disabled}
            onClick={() => submit(action)}
          >
            {sending === action.label ? action.busyLabel : action.label}
          </button>
        ))}
      </div>
    </div>
  );
}
