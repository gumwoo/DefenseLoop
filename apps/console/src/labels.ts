// 화면에 보이는 이름. 값 자체(상태, 코드)는 API가 주는 그대로 두고, 모르는 값은 원래 이름으로 보여 준다.
import type {
  AnalysisResult,
  IncidentDetail,
  IncidentState,
  NetworkChange,
  ResponsePlan,
  Role,
  RuleChange,
} from "@/api";

export const stateLabel: Record<IncidentState, string> = {
  DETECTED: "탐지됨",
  TRIAGED: "분석 대기",
  PROPOSED: "대응 준비 중",
  VALIDATED: "승인 대기",
  APPROVED: "승인됨",
  APPLYING: "적용 중",
  VERIFYING: "적용 확인 중",
  RESOLVED: "해결됨",
  ROLLING_BACK: "되돌리는 중",
  ROLLED_BACK: "되돌림",
  MANUAL_REQUIRED: "수동 조치 필요",
};

/** 상태의 색은 사람이 처리할 상태에만 쓴다. 나머지는 모두 회색이다. */
export type Tone = "neutral" | "waiting" | "danger";

export const stateTone: Record<IncidentState, Tone> = {
  DETECTED: "neutral",
  TRIAGED: "neutral",
  PROPOSED: "neutral",
  VALIDATED: "waiting",
  APPROVED: "neutral",
  APPLYING: "neutral",
  VERIFYING: "neutral",
  RESOLVED: "neutral",
  ROLLING_BACK: "neutral",
  ROLLED_BACK: "neutral",
  MANUAL_REQUIRED: "danger",
};

export type StateGroup = "todo" | "approval" | "manual" | "open" | "closed";

/** 목록에서 고르는 상태. 처리 필요는 사람이 처리할 두 상태를 함께 본다. */
export const stateGroups: { id: StateGroup; label: string; states: IncidentState[] }[] = [
  { id: "todo", label: "처리 필요", states: ["VALIDATED", "MANUAL_REQUIRED"] },
  { id: "approval", label: "승인 대기", states: ["VALIDATED"] },
  { id: "manual", label: "수동 조치 필요", states: ["MANUAL_REQUIRED"] },
  {
    id: "open",
    label: "진행 중",
    states: ["DETECTED", "TRIAGED", "PROPOSED", "APPROVED", "APPLYING", "VERIFYING", "ROLLING_BACK"],
  },
  { id: "closed", label: "끝남", states: ["RESOLVED", "ROLLED_BACK"] },
];

export const roleLabel: Record<Role, string> = {
  SECURITY_OPERATOR: "보안 운영자",
  AUDITOR: "감사자",
};

type IncidentType = NonNullable<AnalysisResult["incidentType"]>;
type RiskLevel = NonNullable<AnalysisResult["riskLevel"]>;
type Uncertainty = NonNullable<AnalysisResult["uncertainty"]>;

export const incidentTypeLabel: Record<IncidentType, string> = {
  WEB_ATTACK_BLOCKED: "WAF가 막은 공격",
  WAF_MISS: "WAF가 놓친 공격",
  WAF_FALSE_POSITIVE: "오탐(정상 요청)",
  UNDETERMINED: "판단 못 함",
  NETWORK_POLICY_VIOLATION: "허용되지 않은 내부 통신",
  LOOKUP_ENUMERATION: "대량 조회",
};

export const riskLabel: Record<RiskLevel, string> = {
  LOW: "낮음",
  MEDIUM: "보통",
  HIGH: "높음",
  CRITICAL: "긴급",
};

export const uncertaintyLabel: Record<Uncertainty, string> = {
  LOW: "낮음",
  MEDIUM: "보통",
  HIGH: "높음",
};

const assetKinds: Record<string, string> = {
  WEB_APP: "웹앱",
  WAF_WEB_ACL: "WAF 규칙 세트",
  DATABASE: "데이터베이스",
  K8S_NAMESPACE: "Kubernetes 네임스페이스",
};

export function assetKindLabel(kind: string): string {
  return assetKinds[kind] ?? kind;
}

/** 모델이 쓴 값의 이름. 모델은 "__proto__"처럼 객체에 원래 있는 이름도 쓸 수 있어, 직접 적은 이름만 찾는다. */
function nameOf(names: Record<string, string>, value: string): string {
  return Object.hasOwn(names, value) ? names[value] : value;
}

const templates: Record<string, string> = {
  "waf-rule-block-v1": "WAF 규칙을 차단으로 변경",
  "waf-rule-count-v1": "WAF 규칙을 관측으로 변경",
  "network-policy-restore-v1": "네트워크 정책을 허용 목록대로 복구",
  MANUAL_REQUIRED: "수동 조치",
  NO_ACTION: "대응 없음",
};

export function templateLabel(id: string): string {
  return nameOf(templates, id);
}

/** 규칙을 바꾼 뒤의 동작마다 화면에 쓰는 말. */
export const ruleChangeLabel: Record<RuleChange["action"], string> = {
  BLOCK: "관측 → 차단",
  COUNT: "차단 → 관측",
};

/** 바꾸기 전 정책이 네임스페이스의 모든 Pod를 허용하던 것(control-plane의 NetworkPolicyAdapter). */
export const ALL_PODS = "*";

/** 라벨 값에는 =와 빈칸을 쓸 수 없다. 있으면 이름이 아니라 셀렉터다. */
const isSelector = (source: string) => /[= ]/.test(source);

/** 정책이 허용하는 출발지마다 바뀌는 것. 바뀌는 것을 먼저 둔다. */
export function sourceChanges({ sourcesBefore, sourcesAfter }: NetworkChange) {
  const removed = sourcesBefore.filter((source) => !sourcesAfter.includes(source));
  // 모든 Pod를 허용했으면 남길 출발지도 이미 허용하던 것이다. 추가로 보이면 새로 여는 것으로 읽힌다.
  const isKept = (source: string) => sourcesBefore.includes(source) || sourcesBefore.includes(ALL_PODS);
  // 셀렉터가 어떤 Pod를 골랐는지는 여기서 알 수 없다.
  const note = removed.some(isSelector) ? "(제거할 셀렉터가 이미 허용했을 수 있음)" : "";
  return [
    ...removed.map((source) => ({ source, result: "제거", changes: true })),
    ...sourcesAfter
      .filter((source) => !isKept(source))
      .map((source) => ({ source, result: `추가${note}`, changes: true })),
    ...sourcesAfter.filter(isKept).map((source) => ({ source, result: "그대로 둠", changes: false })),
  ];
}

// CRS 규칙 번호의 앞 세 자리는 규칙 파일이고, 파일마다 찾는 공격이 하나다.
const ruleKinds: Record<string, string> = {
  911: "허용하지 않는 메서드",
  913: "스캐너",
  920: "HTTP 규약 위반",
  921: "HTTP 규약 공격",
  922: "멀티파트 공격",
  930: "로컬 파일 접근",
  931: "원격 파일 포함",
  932: "원격 명령 실행",
  933: "PHP 공격",
  934: "일반 애플리케이션 공격",
  941: "XSS",
  942: "SQL 인젝션",
  943: "세션 고정",
  944: "Java 공격",
};

/** CRS 규칙이 찾는 공격. 요청을 탐지하는 규칙 파일의 번호가 아니면 "-"다. */
export function ruleKindLabel(ruleId: string): string {
  return (/^9\d{5}$/.test(ruleId) && ruleKinds[ruleId.slice(0, 3)]) || "-";
}

const findingFields: Record<string, string> = {
  matchedRule: "걸린 규칙",
  requestCount: "요청 수",
  wafDecision: "WAF 판정",
  disallowedConnection: "허용되지 않은 통신",
  enumeratedLookup: "대량 조회한 API",
  kevListed: "KEV 등재",
  affectedVersion: "영향받는 버전",
  assetExposed: "자산 노출",
};

export function findingLabel(field: string): string {
  return nameOf(findingFields, field);
}

// 값의 뜻은 eval/label-guide.md 2-2절의 판정표다.
const findingValues: Record<string, Record<string, string>> = {
  matchedRule: { none: "없음", unknown: "알 수 없음" },
  disallowedConnection: { none: "없음", unknown: "알 수 없음" },
  enumeratedLookup: { unknown: "알 수 없음" },
  wafDecision: {
    content: "막힘(공격 탐지 규칙에 걸림)",
    policy: "막힘(요청 형태를 보는 규칙에 걸림)",
    mixed: "막힘(공격 탐지 규칙과 요청 형태를 보는 규칙에 걸림)",
    other: "막힘(탐지 규칙에 걸리지 않음)",
    matched: "통과(규칙에 걸림)",
    unverified: "통과(걸린 규칙을 확인할 수 없음)",
    pass: "통과(규칙에 걸리지 않음)",
    unknown: "정할 수 없음(분류하지 않은 규칙에 걸렸거나 기록을 읽지 못함)",
  },
};

export function findingValueLabel(field: string, value: string): string {
  return Object.hasOwn(findingValues, field) ? nameOf(findingValues[field], value) : value;
}

export const analyzerLabel: Record<ResponsePlan["analyzer"], string> = {
  MODEL: "모델 출력",
  RULES: "규칙 분석",
};

const actors: Record<string, string> = {
  "system:analysis": "분석 에이전트",
  "system:rule-analysis": "규칙 분석",
  "system:detection": "탐지",
  "system:validator": "검증기",
  "system:response": "대응 워커",
  "system:local-samples": "로컬 시연 데이터",
};

/** user:<계정 ID>는 계정 ID로, 아는 system:<이름>은 한국어로 보여 준다. */
export function actorLabel(actor: string): string {
  if (actor.startsWith("user:")) {
    return actor.slice("user:".length);
  }
  return actors[actor] ?? actor;
}

/** 대상 자산이 WAF인지 네트워크 정책인지에 따라 다른 말. */
const wafWords = {
  policyActive: "WAF에 켜진 것을 확인",
  plannedAgain:
    "그 사이 WAF 정책이나 정상 요청 기준이 바뀌어, 승인한 대응안을 적용하지 않고 규칙을 다시 정했습니다. 다시 승인해야 적용됩니다.",
  approvalExample: "예: 근거 로그와 대상 규칙 세트를 확인함",
  closingExample: "예: 요청 로그를 확인하고 차단 규칙을 직접 추가함",
};

const networkWords: typeof wafWords = {
  policyActive: "네트워크 정책이 켜진 것을 확인",
  plannedAgain:
    "그 사이 네트워크 정책이나 허용 목록이 바뀌어, 승인한 대응안을 적용하지 않고 출발지를 다시 정했습니다. 다시 승인해야 적용됩니다.",
  approvalExample: "예: 남길 출발지 말고는 이 서비스를 쓰지 않는 것을 확인함",
  closingExample: "예: Pod 라벨을 고치고 허용되지 않은 통신이 막힌 것을 확인함",
};

/** 대량 조회의 대상도 WAF지만 규칙으로 대응하지 않는다. */
const lookupWords: typeof wafWords = {
  ...wafWords,
  closingExample: "예: 조회한 IP를 차단하고 앱에 조회 권한 확인을 추가함",
};

export type ResponseWords = typeof wafWords;

/** 대상 자산의 종류로 대응을 가른다. control-plane의 ResponseJobs와 같은 기준이다. */
export function wordsFor({ target, lookupClients }: IncidentDetail): ResponseWords {
  if (lookupClients) {
    return lookupWords;
  }
  return target?.kind === "K8S_NAMESPACE" ? networkWords : wafWords;
}

const actions: Record<string, string> = {
  PLAN_APPROVED: "대응안 승인",
  PLAN_REJECTED: "대응안 반려",
};

export function actionLabel(action: string, words: ResponseWords): string {
  return action === "POLICY_ACTIVE" ? words.policyActive : (actions[action] ?? action);
}

// 검증기 규칙 코드(control-plane의 Violation.Code). 감사 기록의 사유에 코드로 남는다.
const violations: Record<string, string> = {
  SCHEMA_INVALID: "분석 결과가 계약 형식에 맞지 않음",
  INCIDENT_MISMATCH: "다른 사건의 분석 결과",
  EVIDENCE_NOT_PROVIDED: "이 사건에 제공하지 않은 근거를 인용함",
  ASSET_NOT_REGISTERED: "등록되지 않은 자산을 영향 범위에 넣음",
  INCIDENT_TYPE_MISMATCH: "이 사건에 맞지 않는 사건 유형",
  MANUAL_REQUIRED_SELECTED: "분석 결과가 수동 조치를 선택함",
  NO_ACTION_SELECTED: "분석 결과가 대응 없음을 선택함",
  TEMPLATE_NOT_ALLOWED: "허용 목록에 없는 대응 템플릿",
  IMPACT_SCOPE_EMPTY: "영향 자산이 비어 있음",
  UNCERTAINTY_HIGH: "판단이 불확실한데 대응을 선택함",
  TARGET_MISSING: "대응할 자산이 정해지지 않음",
  TARGET_KIND_NOT_ALLOWED: "이 템플릿을 적용할 수 없는 자산 종류",
};

/** 사유 문자열에서 아는 규칙 코드를 찾아 설명으로 바꾼다. 코드는 한 번씩만 센다. */
export function violationsIn(reason: string): string[] {
  const found = new Set(reason.match(/\b[A-Z][A-Z_]+[A-Z]\b/g) ?? []);
  return [...found].filter((code) => code in violations).map((code) => violations[code]);
}

/** 사유에 다 적지 못한 위반 수. AnalysisIntake가 끝에 " (+N more)"로 붙인다. */
export function hiddenViolations(reason: string): number {
  const match = / \(\+(\d+) more\)$/.exec(reason);
  return match ? Number(match[1]) : 0;
}

/**
 * 분석과 검증이 남긴 사유(control-plane의 AnalysisIntake)를 한국어로 바꾼다. 모르는 형식이면 원문 그대로 둔다. 대응 워커의 사유는 처음부터 한국어다.
 * 사람이 쓴 사유는 바꾸지 않는다. 원문은 감사 로그에 그대로 있다.
 */
export function reasonLabel(actor: string, reason: string): string {
  if (!actor.startsWith("system:")) {
    return reason;
  }
  // 에이전트가 답하지 못해 규칙으로 분석했으면 그 이유가 ". " 뒤에 붙어 있다.
  const [result, ...why] = reason.split(". ");
  if (result.startsWith("analysis result ")) {
    return ["분석 결과 수신", ...why].join(". ");
  }
  const blocked = reason.startsWith("rejected: ")
    ? "검증기 거절"
    : reason.startsWith("no proposal: ")
      ? "대응안 없음"
      : undefined;
  const found = violationsIn(result);
  if (blocked && found.length > 0) {
    const more = hiddenViolations(result);
    return [`${blocked}: ${found.join(", ")}${more > 0 ? ` 외 위반 ${more}건` : ""}`, ...why].join(". ");
  }
  return reason;
}
