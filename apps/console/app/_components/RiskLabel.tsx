import type { AnalysisResult } from "@/api";
import { riskLabel } from "@/labels";

/** 위험도. 단계마다 바탕색이 다르고, 이름을 함께 적어 색을 구분하지 못해도 읽힌다. */
export function RiskLabel({ level }: { level: NonNullable<AnalysisResult["riskLevel"]> }) {
  return <span className={`risk-label risk-${level.toLowerCase()}`}>{riskLabel[level] ?? level}</span>;
}
