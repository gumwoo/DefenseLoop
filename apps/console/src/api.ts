// control-plane API. 응답 타입은 control-plane 코드에서 만든 OpenAPI 문서로 생성한다(just gen-console). 손으로 쓰지 않는다.
import type { components } from "@/generated/api";

type Schemas = components["schemas"];

export type Session = Schemas["Session"];
export type Csrf = Schemas["Csrf"];
export type User = Schemas["User"];
export type Role = User["role"];
export type IncidentList = Schemas["IncidentList"];
export type IncidentSummary = Schemas["IncidentSummary"];
export type IncidentDetail = Schemas["IncidentDetail"];
export type IncidentState = IncidentSummary["state"];
export type HistoryEntry = Schemas["HistoryEntry"];
export type ResponsePlan = Schemas["ResponsePlan"];
export type AnalysisResult = Schemas["AnalysisResult"];
export type RuleChange = Schemas["RuleChange"];
export type NetworkChange = Schemas["NetworkChange"];
export type LookupClients = Schemas["LookupClients"];
export type AssetRef = Schemas["AssetRef"];

/** 200·204가 아닌 응답. 401이면 로그인이 끝났다. */
export class ApiError extends Error {
  constructor(readonly status: number) {
    super(`HTTP ${status}`);
  }
}

/**
 * 사람이 하지 않은 요청(이벤트를 받아 다시 읽기, 스트림이 끊겼을 때 세션 확인)에 붙인다.
 * control-plane은 이 요청을 세션을 쓴 것으로 세지 않는다(IdleSessionFilter). 세면 사건이 계속 들어오는 동안 비워 둔 화면이 로그아웃되지 않는다.
 */
const BACKGROUND = { "DefenseLoop-Background": "1" };

async function getJson<T>(path: string, background: boolean): Promise<T> {
  const response = await fetch(path, {
    headers: { Accept: "application/json", ...(background ? BACKGROUND : {}) },
    cache: "no-store",
  });
  if (!response.ok) {
    throw new ApiError(response.status);
  }
  return (await response.json()) as T;
}

export function getSession(background = false): Promise<Session> {
  return getJson<Session>("/api/session", background);
}

/** 맞지 않으면 false. 계정이 없든 비밀번호가 틀리든 서버는 같은 401을 준다. */
export async function login(username: string, password: string): Promise<boolean> {
  // 로그인 화면이 떠 있는 동안에도 다른 탭의 스트림이나 배경 요청이 로그인 전 세션을 끝낼 수 있다(IdleSessionFilter). 토큰은 보내기 직전에 받는다.
  const { csrf } = await getSession();
  const response = await fetch("/api/session", {
    method: "POST",
    headers: { [csrf.header]: csrf.token, "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ username, password }),
  });
  if (response.status === 401) {
    return false;
  }
  if (!response.ok) {
    throw new ApiError(response.status);
  }
  return true;
}

export async function logout(csrf: Csrf): Promise<void> {
  const response = await fetch("/api/session", { method: "DELETE", headers: { [csrf.header]: csrf.token } });
  if (!response.ok) {
    throw new ApiError(response.status);
  }
}

export function getIncidents(background = false): Promise<IncidentList> {
  return getJson<IncidentList>("/api/incidents", background);
}

export function getIncident(id: string, background = false): Promise<IncidentDetail> {
  return getJson<IncidentDetail>(`/api/incidents/${encodeURIComponent(id)}`, background);
}

/** 대응안을 승인하거나 반려한다. 응답 코드를 그대로 돌려준다(204, 404, 409 등). */
export function decide(csrf: Csrf, planId: string, decision: "approve" | "reject", reason: string): Promise<number> {
  return postReason(csrf, `/api/response-plans/${encodeURIComponent(planId)}/${decision}`, reason);
}

/** 수동 조치가 필요한 사건을 해결로 닫는다. 응답 코드를 그대로 돌려준다. */
export function closeIncident(csrf: Csrf, incidentId: string, reason: string): Promise<number> {
  return postReason(csrf, `/api/incidents/${encodeURIComponent(incidentId)}/close`, reason);
}

async function postReason(csrf: Csrf, path: string, reason: string): Promise<number> {
  const body: Schemas["DecisionRequest"] = { reason };
  const response = await fetch(path, {
    method: "POST",
    headers: { [csrf.header]: csrf.token, "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  return response.status;
}
