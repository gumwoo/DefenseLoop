import { type Conditions, hasConditions, periods } from "@/conditions";
import { riskLabel, stateGroups } from "@/labels";

const risks = ["CRITICAL", "HIGH", "MEDIUM", "LOW"] as const;

type Props = {
  conditions: Conditions;
  onChange: (conditions: Conditions) => void;
  onReset: () => void;
  /** 조건에 맞는 사건 수와 받아 온 사건 수. 목록을 아직 읽지 못했으면 total이 없다. */
  matched: number;
  total: number | undefined;
};

/** 사건 표 위의 검색과 조건. 입력하거나 고르는 대로 바로 거른다. */
export function ConditionBar({ conditions, onChange, onReset, matched, total }: Props) {
  return (
    <div className="conditions" role="search" aria-label="사건 검색">
      <div className="search">
        <svg width="16" height="16" viewBox="0 0 16 16" aria-hidden="true">
          <circle cx="7" cy="7" r="4.5" fill="none" stroke="currentColor" strokeWidth="1.5" />
          <path d="m10.5 10.5 3.5 3.5" fill="none" stroke="currentColor" strokeWidth="1.5" />
        </svg>
        <input
          type="search"
          className="input"
          aria-label="사건, 대상 자산, 사건 ID 검색"
          placeholder="사건, 대상 자산, 사건 ID 검색"
          autoComplete="off"
          value={conditions.query}
          onChange={(event) => onChange({ ...conditions, query: event.target.value })}
        />
      </div>
      <label className="by-state">
        <span>상태</span>
        <select
          className="input"
          value={conditions.state}
          onChange={(event) => onChange({ ...conditions, state: event.target.value as Conditions["state"] })}
        >
          <option value="">전체</option>
          {stateGroups.map(({ id, label }) => (
            <option key={id} value={id}>
              {label}
            </option>
          ))}
        </select>
      </label>
      <label>
        <span>위험도</span>
        <select
          className="input"
          value={conditions.risk}
          onChange={(event) => onChange({ ...conditions, risk: event.target.value as Conditions["risk"] })}
        >
          <option value="">전체</option>
          {risks.map((risk) => (
            <option key={risk} value={risk}>
              {riskLabel[risk]}
            </option>
          ))}
        </select>
      </label>
      <label>
        <span>상태 바뀐 시각</span>
        <select
          className="input"
          value={conditions.period}
          onChange={(event) => onChange({ ...conditions, period: event.target.value as Conditions["period"] })}
        >
          <option value="">전체</option>
          {periods.map(({ id, label }) => (
            <option key={id} value={id}>
              {label}
            </option>
          ))}
        </select>
      </label>
      {/* 조건을 켜 둔 채 잊으면 새 사건을 놓친다. 걸러진 상태라는 것이 항상 보이게 한다. */}
      <span className="matched num" role="status">
        {hasConditions(conditions) && total !== undefined && `${total}건 중 ${matched}건`}
      </span>
      {hasConditions(conditions) && (
        <button type="button" className="btn btn-text" onClick={onReset}>
          초기화
        </button>
      )}
    </div>
  );
}
