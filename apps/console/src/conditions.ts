// 사건 표의 검색과 조건. 받아 온 목록 안에서만 거른다.
import type { IncidentSummary } from "@/api";
import { type StateGroup, stateGroups } from "@/labels";

const HOUR_MS = 3_600_000;

export const periods = [
  { id: "1h", label: "최근 1시간", ms: HOUR_MS },
  { id: "24h", label: "최근 24시간", ms: 24 * HOUR_MS },
  { id: "7d", label: "최근 7일", ms: 7 * 24 * HOUR_MS },
  { id: "30d", label: "최근 30일", ms: 30 * 24 * HOUR_MS },
] as const;

/** 빈 문자열이면 그 조건을 쓰지 않는다. */
export type Conditions = {
  query: string;
  state: StateGroup | "";
  risk: NonNullable<IncidentSummary["riskLevel"]> | "";
  period: (typeof periods)[number]["id"] | "";
};

export const noConditions: Conditions = { query: "", state: "", risk: "", period: "" };

export function hasConditions({ query, state, risk, period }: Conditions): boolean {
  return query.trim() !== "" || state !== "" || risk !== "" || period !== "";
}

/** 조건을 모두 만족하는 사건만 남긴다. 검색어는 띄어 쓴 낱말이 모두 제목, 대상 자산 이름, 사건 ID 중 어딘가에 있어야 한다. */
export function applyConditions(
  incidents: IncidentSummary[],
  { query, state, risk, period }: Conditions,
  now: number,
): IncidentSummary[] {
  const words = query.toLowerCase().split(/\s+/).filter(Boolean);
  const states = stateGroups.find(({ id }) => id === state)?.states;
  const ms = periods.find(({ id }) => id === period)?.ms;
  return incidents.filter((incident) => {
    const text = `${incident.title}\n${incident.target?.name ?? ""}\n${incident.id}`.toLowerCase();
    return (
      words.every((word) => text.includes(word)) &&
      (states === undefined || states.includes(incident.state)) &&
      (risk === "" || incident.riskLevel === risk) &&
      (ms === undefined || now - new Date(incident.stateChangedAt).getTime() <= ms)
    );
  });
}
