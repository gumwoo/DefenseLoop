"use client";

import type { IncidentList } from "@/api";
import { StateText } from "./StateBadge";
import { formatAgo } from "@/format";
import { type Filter, filters, riskLabel } from "@/labels";

const emptyText: Record<Filter, string> = {
  all: "사건 없음",
  approval: "승인 대기 사건 없음",
  manual: "사람 판단이 필요한 사건 없음",
  open: "진행 중인 사건 없음",
  closed: "끝난 사건 없음",
};

type Props = {
  list: IncidentList | undefined;
  failed: boolean;
  filter: Filter;
  onFilter: (filter: Filter) => void;
  selected: string | undefined;
  onSelect: (id: string) => void;
  now: number;
  onRetry: () => void;
};

export function IncidentListPane({ list, failed, filter, onFilter, selected, onSelect, now, onRetry }: Props) {
  const incidents = list?.incidents ?? [];
  const count = (id: Filter) => {
    const states = filters.find((f) => f.id === id)?.states;
    return states ? incidents.filter((incident) => states.includes(incident.state)).length : incidents.length;
  };
  const states = filters.find((f) => f.id === filter)?.states;
  const shown = states ? incidents.filter((incident) => states.includes(incident.state)) : incidents;

  return (
    <section className="list-pane" aria-labelledby="list-title">
      <div className="list-head">
        <h1 id="list-title">사건</h1>
      </div>
      <div className="filters" role="group" aria-label="상태 필터">
        {filters.map((f) => (
          <button
            key={f.id}
            type="button"
            className="filter"
            aria-pressed={filter === f.id}
            onClick={() => onFilter(f.id)}
          >
            {f.label}
            {list && <span className="num">{count(f.id)}</span>}
          </button>
        ))}
      </div>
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
          <strong>{emptyText[filter]}</strong>
        </div>
      )}
      {shown.length > 0 && (
        <ul className="incident-list">
          {shown.map((incident) => (
            <li key={incident.id}>
              <button
                type="button"
                className="incident-row"
                aria-current={incident.id === selected}
                onClick={() => onSelect(incident.id)}
              >
                <span className="title">{incident.title}</span>
                <span className="meta">
                  <StateText state={incident.state} />
                  {incident.target && <span>{incident.target.name}</span>}
                  {incident.riskLevel && <span>위험도 {riskLabel[incident.riskLevel]}</span>}
                  <span className="num">{formatAgo(incident.stateChangedAt, now)}</span>
                </span>
              </button>
            </li>
          ))}
        </ul>
      )}
      {list?.truncated && <p className="hint empty">최근 상태가 바뀐 200건만 표시합니다.</p>}
    </section>
  );
}
