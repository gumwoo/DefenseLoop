"use client";

import {
  type Csrf,
  type HistoryEntry,
  type IncidentDetail,
  type LookupClients,
  type NetworkChange,
  type ResponsePlan,
  type Role,
  type RuleChange,
  closeIncident,
  decide,
} from "@/api";
import { DecisionForm } from "./DecisionForm";
import { RiskLabel } from "./RiskLabel";
import { StateLabel } from "./StateBadge";
import { formatDateTime, formatDuration, formatTime } from "@/format";
import {
  ALL_PODS,
  type ResponseWords,
  actionLabel,
  actorLabel,
  analyzerLabel,
  assetKindLabel,
  findingLabel,
  findingValueLabel,
  incidentTypeLabel,
  ruleChangeLabel,
  ruleKindLabel,
  sourceChanges,
  stateLabel,
  templateLabel,
  uncertaintyLabel,
  reasonLabel,
  hiddenViolations,
  violationsIn,
  wordsFor,
} from "@/labels";

type Props = {
  detail: IncidentDetail;
  role: Role;
  csrf: Csrf;
  onDecided: () => void;
  onSessionEnded: () => void;
};

export function IncidentDetailView({ detail, role, csrf, onDecided, onSessionEnded }: Props) {
  const plan = detail.plan;
  const words = wordsFor(detail);
  const targetChanged = plan !== undefined && (plan.targetAssetId ?? null) !== (detail.target?.id ?? null);

  return (
    <article className="detail" aria-labelledby="incident-title">
      <div className="detail-top">
        <div>
          <StateLabel state={detail.state} />
        </div>
        <h1 id="incident-title">{detail.title}</h1>
        <dl className="facts">
          <div>
            <dt>대상 자산</dt>
            <dd>{detail.target ? `${detail.target.name} · ${assetKindLabel(detail.target.kind)}` : "없음"}</dd>
          </div>
          {detail.source && (
            <div>
              <dt>탐지 자산</dt>
              <dd>
                {detail.source.name} · {assetKindLabel(detail.source.kind)}
              </dd>
            </div>
          )}
          <div>
            <dt>상태 바뀐 시각</dt>
            <dd className="num">{formatDateTime(detail.stateChangedAt)}</dd>
          </div>
          <div>
            <dt>처음 기록</dt>
            <dd className="num">{formatDateTime(detail.createdAt)}</dd>
          </div>
          <div className="wide">
            <dt>사건 ID</dt>
            <dd className="mono">{detail.id}</dd>
          </div>
        </dl>
      </div>

      {detail.state === "MANUAL_REQUIRED" && <ManualReason history={detail.history} />}

      {detail.lookupClients && <LookupClientsSection lookupClients={detail.lookupClients} />}

      <PlanSection plan={plan} />

      {plan?.change && <ChangeSection change={plan.change} />}
      {plan?.networkChange && <NetworkChangeSection change={plan.networkChange} />}

      {detail.state === "VALIDATED" && plan && (
        <section className="section section-decide" aria-labelledby="decide-title">
          <h2 id="decide-title">결정</h2>
          {plannedAgain(detail.history) && <p className="notice">{words.plannedAgain}</p>}
          {targetChanged && <p className="notice notice-error">검증 이후 대상 자산이 바뀌어 반려만 할 수 있습니다.</p>}
          {role === "SECURITY_OPERATOR" ? (
            <DecisionForm
              key={plan.id}
              // 대상 자산이 바뀌었으면 서버가 승인을 거절하므로 반려만 받는다.
              actions={[
                {
                  label: "승인",
                  busyLabel: "승인 중",
                  disabled: targetChanged,
                  send: (reason) => decide(csrf, plan.id, "approve", reason),
                },
                { label: "반려", busyLabel: "반려 중", send: (reason) => decide(csrf, plan.id, "reject", reason) },
              ]}
              failures={{
                404: "대응안이 새로 바뀌었습니다. 새 대응안을 확인하세요.",
                409: "이미 결정됐거나 지금은 결정할 수 없는 대응안입니다. 최신 상태를 다시 불러왔습니다.",
              }}
              placeholder={words.approvalExample}
              onDecided={onDecided}
              onSessionEnded={onSessionEnded}
            />
          ) : (
            <p className="notice">감사자 계정에는 결정 권한이 없습니다.</p>
          )}
        </section>
      )}

      {detail.state === "MANUAL_REQUIRED" && (
        <section className="section section-decide" aria-labelledby="decide-title">
          <h2 id="decide-title">결정</h2>
          {plan?.analysis?.templateId === "NO_ACTION" &&
            (plan.analysis.incidentType === "WAF_MISS" || plan.analysis.incidentType === "UNDETERMINED") && (
              <p className="notice notice-error">
                {plan.analysis.incidentType === "WAF_MISS"
                  ? "사건 유형은 WAF가 놓친 공격인데 대응 없음을 선택한 분석 결과입니다."
                  : "사건 유형을 판단하지 못했는데 대응 없음을 선택한 분석 결과입니다."}{" "}
                요청 로그를 직접 확인하세요.
              </p>
            )}
          {role === "SECURITY_OPERATOR" ? (
            <DecisionForm
              key={detail.id}
              actions={[
                { label: "해결", busyLabel: "저장 중", send: (reason) => closeIncident(csrf, detail.id, reason) },
              ]}
              failures={{
                404: "사건을 찾을 수 없습니다.",
                409: "이미 해결됐거나 상태가 바뀐 사건입니다. 최신 상태를 다시 불러왔습니다.",
              }}
              placeholder={words.closingExample}
              onDecided={onDecided}
              onSessionEnded={onSessionEnded}
            />
          ) : (
            <p className="notice">감사자 계정에는 결정 권한이 없습니다.</p>
          )}
        </section>
      )}

      <section className="section" aria-labelledby="history-title">
        <h2 id="history-title">기록</h2>
        {detail.history.length === 0 ? (
          <p className="muted">기록 없음</p>
        ) : (
          <ol className="timeline">
            {timelineOf(detail.history).map(({ entry, decision }) => (
              <li key={entry.sequence}>
                <span className="when num" title={formatDateTime(entry.occurredAt)}>
                  {formatTime(entry.occurredAt)}
                </span>
                <span className="what">
                  <span>
                    <strong>{describe(entry, words)}</strong> <span className="who">· {actorLabel(entry.actor)}</span>
                  </span>
                  {(decision || entry.reason) && (
                    <span className="muted">
                      {[
                        decision && actionLabel(decision, words),
                        entry.reason && reasonLabel(entry.actor, entry.reason),
                      ]
                        .filter(Boolean)
                        .join(": ")}
                    </span>
                  )}
                </span>
              </li>
            ))}
          </ol>
        )}
      </section>
    </article>
  );
}

type TimelineItem = { entry: HistoryEntry; decision?: string };

/**
 * 승인·반려 한 번은 사건 전이와 대응안 기록을 한 트랜잭션에서 하나씩 남긴다(control-plane의 ResponsePlans). 같은 결정이므로 한 줄로 보여 준다.
 * 바로 이어지고 시각, 계정, 사유가 모두 같을 때만 합친다. 짝이 맞지 않는 기록은 숨기지 않고 따로 보여 준다.
 */
function timelineOf(history: HistoryEntry[]): TimelineItem[] {
  const items: TimelineItem[] = [];
  for (const entry of history) {
    const last = items.at(-1);
    if (
      last &&
      !last.decision &&
      last.entry.toState &&
      entry.subjectType === "response_plan" &&
      entry.occurredAt === last.entry.occurredAt &&
      entry.actor === last.entry.actor &&
      entry.reason === last.entry.reason
    ) {
      last.decision = entry.action;
    } else {
      items.push({ entry });
    }
  }
  return items;
}

function describe(entry: HistoryEntry, words: ResponseWords): string {
  if (entry.fromState && entry.toState) {
    return `${stateLabel[entry.fromState]} → ${stateLabel[entry.toState]}`;
  }
  return actionLabel(entry.action, words);
}

/** 지금 대응안이 승인한 것을 적용하지 않고 다시 정한 것인지. 이유를 알리지 않으면 승인이 먹지 않은 것처럼 보인다. */
function plannedAgain(history: HistoryEntry[]): boolean {
  return [...history].reverse().find((e) => e.toState === "PROPOSED")?.fromState === "APPLYING";
}

/** 수동 조치가 필요해진 마지막 전이의 사유. */
function ManualReason({ history }: { history: HistoryEntry[] }) {
  const entry = [...history].reverse().find((e) => e.toState === "MANUAL_REQUIRED");
  if (!entry) {
    return null;
  }
  const reasons = violationsIn(entry.reason ?? "");
  const more = hiddenViolations(entry.reason ?? "");
  const byPerson = entry.actor.startsWith("user:");
  return (
    <section className="section" aria-labelledby="manual-title">
      <h2 id="manual-title">수동 조치 필요 사유</h2>
      {byPerson ? (
        <p>
          {actorLabel(entry.actor)} 계정이 대응안을 반려함{entry.reason ? `: ${entry.reason}` : ""}
        </p>
      ) : reasons.length > 0 ? (
        <ul className="reason-list">
          {reasons.map((reason) => (
            <li key={reason}>{reason}</li>
          ))}
          {more > 0 && <li>그 밖의 위반 {more}건</li>}
        </ul>
      ) : (
        <p>{entry.reason ?? "사유 기록 없음"}</p>
      )}
    </section>
  );
}

/** 대량 조회의 기준을 넘은 IP. 자동으로 막지 않으므로 사람이 막을 IP를 여기서 확인한다. */
function LookupClientsSection({ lookupClients: { total, clients } }: { lookupClients: LookupClients }) {
  return (
    <section className="section" aria-labelledby="lookup-title">
      <h2 id="lookup-title">
        기준을 넘은 IP <span className="heading-note">WAF 로그로 계산</span>
      </h2>
      {total > clients.length && (
        <p className="notice">
          IP {total.toLocaleString("ko-KR")}개 가운데 서로 다른 값을 많이 조회한 {clients.length}개만 표시합니다.
        </p>
      )}
      <div className="table-scroll">
        <table className="findings clients">
          <thead>
            <tr>
              <th scope="col">IP</th>
              <th scope="col">서로 다른 값</th>
              <th scope="col">요청</th>
              <th scope="col">넘은 기준</th>
              <th scope="col">넘은 시각</th>
              <th scope="col">마지막 요청</th>
            </tr>
          </thead>
          <tbody>
            {clients.map((it) => (
              <tr key={it.client}>
                <td className="mono">{it.client}</td>
                <td data-label="서로 다른 값">{it.values.toLocaleString("ko-KR")}가지</td>
                <td data-label="요청">{it.requests.toLocaleString("ko-KR")}건</td>
                <td data-label="넘은 기준">
                  {formatDuration(it.limitSeconds)}에 {it.limitValues}가지
                </td>
                <td data-label="넘은 시각">{formatDateTime(it.exceededAt)}</td>
                <td data-label="마지막 요청">{formatDateTime(it.lastAt)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}

/** 승인하면 WAF에서 바뀌는 것. 분석이 쓴 대응안과 섞이지 않게 구역을 나눈다. */
function ChangeSection({ change }: { change: RuleChange }) {
  const rows = [
    ...change.ruleIds.map((id) => ({ id, result: <strong>{ruleChangeLabel[change.action]}</strong> })),
    ...change.keptRuleIds.map((id) => ({
      id,
      result: <span className="muted">그대로 둠(차단하면 정상 요청도 막힐 수 있음)</span>,
    })),
  ];
  return (
    <section className="section" aria-labelledby="change-title">
      <h2 id="change-title">
        WAF에서 바꿀 규칙 <span className="heading-note">WAF 로그로 계산</span>
      </h2>
      {change.uncoveredRequests > 0 && (
        <p className="notice">
          이 사건의 요청 {change.uncoveredRequests}건은 규칙을 바꿔도 계속 통과합니다. 차단할 수 있는 규칙에 걸리지 않은
          요청입니다.
        </p>
      )}
      <div className="table-scroll">
        <table className="findings">
          <thead>
            <tr>
              <th scope="col">규칙</th>
              <th scope="col">찾는 공격</th>
              <th scope="col">변경</th>
            </tr>
          </thead>
          <tbody>
            {rows.map(({ id, result }) => (
              <tr key={id}>
                <td className="mono">{id}</td>
                <td>{ruleKindLabel(id)}</td>
                <td>{result}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}

/** 승인하면 네트워크 정책에서 바뀌는 것. */
function NetworkChangeSection({ change }: { change: NetworkChange }) {
  return (
    <section className="section" aria-labelledby="network-change-title">
      <h2 id="network-change-title">
        네트워크 정책에서 바꿀 출발지 <span className="heading-note">허용 목록으로 계산</span>
      </h2>
      <dl className="facts">
        <div>
          <dt>정책</dt>
          <dd className="mono">{change.policy}</dd>
        </div>
        <div>
          <dt>목적지</dt>
          <dd className="mono">{change.destination}</dd>
        </div>
        <div>
          <dt>포트</dt>
          <dd className="num">TCP {change.port}</dd>
        </div>
      </dl>
      <div className="table-scroll">
        <table className="findings sources">
          <thead>
            <tr>
              <th scope="col">출발지</th>
              <th scope="col">변경</th>
            </tr>
          </thead>
          <tbody>
            {sourceChanges(change).map(({ source, result, changes }) => (
              <tr key={source}>
                {source === ALL_PODS ? <td>네임스페이스의 모든 Pod</td> : <td className="mono">{source}</td>}
                <td>{changes ? <strong>{result}</strong> : <span className="muted">{result}</span>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}

/** 아는 템플릿은 이름과 ID를, 모르는 템플릿은 ID만 보여 준다. */
function TemplateName({ id }: { id: string }) {
  const name = templateLabel(id);
  return name === id ? (
    <span className="mono">{id}</span>
  ) : (
    <>
      {name} <span className="mono muted template-id">{id}</span>
    </>
  );
}

function PlanSection({ plan }: { plan: ResponsePlan | undefined }) {
  if (!plan) {
    return (
      <section className="section" aria-labelledby="plan-title">
        <h2 id="plan-title">대응안</h2>
        <p className="muted">분석 결과 없음</p>
      </section>
    );
  }
  const analysis = plan.analysis;
  return (
    <section className="section" aria-labelledby="plan-title">
      <div className="section-head">
        <h2 id="plan-title">
          대응안 <span className="heading-note">{analyzerLabel[plan.analyzer]}</span>
        </h2>
        <span className="hint num">받은 시각 {formatDateTime(plan.receivedAt)}</span>
      </div>
      {analysis ? (
        <>
          <dl className="facts">
            {analysis.incidentType && (
              <div>
                <dt>사건 유형</dt>
                <dd>{incidentTypeLabel[analysis.incidentType]}</dd>
              </div>
            )}
            <div>
              <dt>대응</dt>
              <dd>
                <TemplateName id={analysis.templateId ?? ""} />
              </dd>
            </div>
            <div>
              <dt>영향 자산</dt>
              <dd className="mono">{(analysis.impactScope ?? []).join(", ") || "없음"}</dd>
            </div>
            {analysis.riskLevel && (
              <div>
                <dt>위험도</dt>
                <dd>
                  <RiskLabel level={analysis.riskLevel} />
                </dd>
              </div>
            )}
            {analysis.uncertainty && (
              <div>
                <dt>불확실성</dt>
                <dd>{uncertaintyLabel[analysis.uncertainty]}</dd>
              </div>
            )}
          </dl>
          {(analysis.findings ?? []).length > 0 && (
            <div className="table-scroll">
              <table className="findings">
                <thead>
                  <tr>
                    <th scope="col">판단 항목</th>
                    <th scope="col">값</th>
                    <th scope="col">근거</th>
                  </tr>
                </thead>
                <tbody>
                  {(analysis.findings ?? []).map((finding, index) => (
                    <tr key={index}>
                      <td>{findingLabel(finding.field ?? "")}</td>
                      <td>{findingValueLabel(finding.field ?? "", finding.value ?? "")}</td>
                      <td className="mono">
                        {/* 모델이 같은 근거를 두 번 쓸 수 있다. */}
                        {(finding.evidenceIds ?? []).map((id, index) => (
                          <span key={`${index}-${id}`} className="evidence">
                            {id}
                          </span>
                        ))}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      ) : (
        <p className="notice">계약 형식이 아니어서 원문만 표시합니다.</p>
      )}
      <details open={!analysis}>
        <summary>받은 원문</summary>
        <pre className="raw">{plan.raw === "" ? "(빈 문자열)" : plan.raw}</pre>
      </details>
    </section>
  );
}
