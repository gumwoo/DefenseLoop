"use client";

import { useEffect, useId, useRef, useState } from "react";

type Props = {
  userId: string;
  roleText: string;
  onSignOut: () => void;
};

/**
 * 머리글 오른쪽의 계정 메뉴. 로그아웃은 메뉴 안 마지막 항목에 둔다
 * (Cloudscape top navigation 패턴: 사용자 이름이나 ID를 단 메뉴, Sign out은 마지막).
 * 항목이 하나라 role="menu" 대신 펼침 버튼(disclosure)으로 만든다.
 */
export function AccountMenu({ userId, roleText, onSignOut }: Props) {
  const [open, setOpen] = useState(false);
  const root = useRef<HTMLDivElement>(null);
  const toggle = useRef<HTMLButtonElement>(null);
  const panelId = useId();

  useEffect(() => {
    if (!open) {
      return;
    }
    const closeOutside = (event: PointerEvent) => {
      if (!root.current?.contains(event.target as Node)) {
        setOpen(false);
      }
    };
    const closeOnEscape = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        setOpen(false);
        toggle.current?.focus();
      }
    };
    document.addEventListener("pointerdown", closeOutside);
    document.addEventListener("keydown", closeOnEscape);
    return () => {
      document.removeEventListener("pointerdown", closeOutside);
      document.removeEventListener("keydown", closeOnEscape);
    };
  }, [open]);

  return (
    <div className="account-menu" ref={root}>
      <button
        ref={toggle}
        type="button"
        className="nav-button"
        aria-expanded={open}
        aria-controls={panelId}
        onClick={() => setOpen((value) => !value)}
      >
        <svg width="16" height="16" viewBox="0 0 16 16" aria-hidden="true">
          <circle cx="8" cy="5" r="3" fill="none" stroke="currentColor" strokeWidth="1.5" />
          <path
            d="M2.5 14.5c.6-3 2.8-4.5 5.5-4.5s4.9 1.5 5.5 4.5"
            fill="none"
            stroke="currentColor"
            strokeWidth="1.5"
          />
        </svg>
        <span>{userId}</span>
        <svg width="10" height="10" viewBox="0 0 10 10" aria-hidden="true">
          <path d="M2 3.5 5 6.5 8 3.5" fill="none" stroke="currentColor" strokeWidth="1.5" />
        </svg>
      </button>
      <div id={panelId} className="account-panel" hidden={!open}>
        <div className="account-who">
          <strong>{userId}</strong>
          <span>{roleText}</span>
        </div>
        <button type="button" className="account-item" onClick={onSignOut}>
          로그아웃
        </button>
      </div>
    </div>
  );
}
