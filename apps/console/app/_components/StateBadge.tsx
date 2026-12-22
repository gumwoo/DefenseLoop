import type { IncidentState } from "@/api";
import { stateLabel, stateTone } from "@/labels";

/** 목록 행의 상태. 배경 없이 모양과 글자로 그린다. */
export function StateText({ state }: { state: IncidentState }) {
  const tone = stateTone[state];
  return <span className={tone === "neutral" ? "state" : `state state-${tone}`}>{stateLabel[state] ?? state}</span>;
}

/** 사건 상세 머리의 상태. 화면에 하나만 둔다. */
export function StateLabel({ state }: { state: IncidentState }) {
  const tone = stateTone[state];
  return (
    <span className={tone === "neutral" ? "state-label" : `state-label state-label-${tone}`}>
      {stateLabel[state] ?? state}
    </span>
  );
}
