"use client";

import type { IncidentList } from "@/api";
import { ConditionBar } from "./ConditionBar";
import { RiskLabel } from "./RiskLabel";
import { StateText } from "./StateBadge";
import { applyConditions, type Conditions } from "@/conditions";
import { formatAgo, formatDateTime } from "@/format";

type Props = {
  list: IncidentList | undefined;
  failed: boolean;
  conditions: Conditions;
  onConditions: (conditions: Conditions) => void;
  onResetConditions: () => void;
  /** order는 연 순간 표에 보이던 사건의 순서다. */
  onOpen: (id: string, order: string[]) => void;
  now: number;
  onRetry: () => void;
};

/** 사건 표. 행을 누르면 그 사건의 상세로 간다. */
export function IncidentListView({
  list,
  failed,
  conditions,
  onConditions,
  onResetConditions,
  onOpen,
  now,
  onRetry,
}: Props) {
  const all = list?.incidents ?? [];
  const shown = applyConditions(all, conditions, now);
  const waiting = all.filter(({ state }) => state === "VALIDATED").length;
  const manual = all.filter(({ state }) => state === "MANUAL_REQUIRED").length;

  return (
    <section aria-labelledby="list-title">
      <div className="list-head">
        <h1 id="list-title">사건</h1>
        {/* 사람이 처리할 사건 수. 조건과 상관없이 센다. 목록을 읽지 못하면 낡은 수라서 숨긴다. */}
        {list && !failed && (
          <p className="todo num">
            <span className={waiting > 0 ? "state state-waiting" : "state"}>승인 대기 {waiting}건</span>
            <span className={manual > 0 ? "state state-danger" : "state"}>수동 조치 필요 {manual}건</span>
          </p>
        )}
      </div>
      <ConditionBar
        conditions={conditions}
        onChange={onConditions}
        onReset={onResetConditions}
        matched={shown.length}
        total={list?.incidents.length}
      />
      {list === undefined && !failed && <p className="loading">불러오는 중</p>}
      {failed && (
        <div className="empty" role="alert">
          <strong>사건 목록을 불러오지 못했습니다</strong>
          <button type="button" className="btn btn-secondary back" onClick={onRetry}>
            다시 시도
          </button>
        </div>
      )}
      {list && shown.length === 0 && (
        <div className="empty">
          {all.length > 0 ? (
            <>
              <strong>조건에 맞는 사건 없음</strong>
              <button type="button" className="btn btn-secondary back" onClick={onResetConditions}>
                조건 초기화
              </button>
            </>
          ) : (
            <strong>사건 없음</strong>
          )}
        </div>
      )}
      {shown.length > 0 && (
        <table className="incidents" aria-labelledby="list-title">
          <thead>
            <tr>
              <th scope="col" className="col-state">
                상태
              </th>
              <th scope="col">사건</th>
              <th scope="col" className="col-target">
                대상 자산
              </th>
              <th scope="col" className="col-risk">
                위험도
              </th>
              <th scope="col" className="col-when">
                상태 바뀐 시각
              </th>
            </tr>
          </thead>
          <tbody>
            {shown.map((incident) => (
              <tr
                key={incident.id}
                onClick={(event) => {
                  // 새 탭이나 새 창으로 여는 클릭은 브라우저가 링크를 열게 둔다.
                  if (event.ctrlKey || event.metaKey || event.shiftKey) {
                    return;
                  }
                  event.preventDefault();
                  onOpen(
                    incident.id,
                    shown.map(({ id }) => id),
                  );
                }}
              >
                <td>
                  <StateText state={incident.state} />
                </td>
                <td className="title">
                  <a id={`incident-${incident.id}`} href={incidentPath(incident.id)}>
                    {incident.title}
                  </a>
                </td>
                <td className={incident.target ? undefined : "none"}>{incident.target?.name ?? "-"}</td>
                <td className={incident.riskLevel ? "risk" : "none"}>
                  {incident.riskLevel ? <RiskLabel level={incident.riskLevel} /> : "-"}
                </td>
                <td className="num" title={formatDateTime(incident.stateChangedAt)}>
                  {formatAgo(incident.stateChangedAt, now)}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {list?.truncated && <p className="hint empty">최근 상태가 바뀐 200건만 표시하고 검색합니다.</p>}
    </section>
  );
}

/** 사건 상세의 주소. */
export function incidentPath(id: string): string {
  return `/?incident=${encodeURIComponent(id)}`;
}
