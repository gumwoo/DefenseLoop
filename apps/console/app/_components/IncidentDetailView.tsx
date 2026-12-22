"use client";

import type { Csrf, HistoryEntry, IncidentDetail, ResponsePlan, Role, RuleChange } from "@/api";
import { DecisionForm } from "./DecisionForm";
import { StateLabel } from "./StateBadge";
import { formatDateTime, formatTime } from "@/format";
import {
  actionLabel,
  actorLabel,
  assetKindLabel,
  findingLabel,
  riskLabel,
  ruleChangeLabel,
  ruleKindLabel,
  stateLabel,
  templateLabel,
  uncertaintyLabel,
  reasonLabel,
  hiddenViolations,
  violationsIn,
} from "@/labels";

type Props = {
  detail: IncidentDetail;
  role: Role;
  csrf: Csrf;
  onBack: () => void;
  onDecided: () => void;
  onSessionEnded: () => void;
};

export function IncidentDetailView({ detail, role, csrf, onBack, onDecided, onSessionEnded }: Props) {
  const plan = detail.plan;
  const targetChanged = plan !== undefined && (plan.targetAssetId ?? null) !== (detail.target?.id ?? null);

  return (
    <article className="detail" aria-labelledby="incident-title">
      <div className="detail-top">
        <button type="button" className="btn btn-text back only-narrow" onClick={onBack}>
          ← 사건 목록
        </button>
        <div>
          <StateLabel state={detail.state} />
        </div>
        <h2 id="incident-title">{detail.title}</h2>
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

      <PlanSection plan={plan} />

      {plan?.change && <ChangeSection change={plan.change} />}

      {detail.state === "VALIDATED" && plan && (
        <section className="section section-decide" aria-labelledby="decide-title">
          <h3 id="decide-title">결정</h3>
          {plannedAgain(detail.history) && (
            <p className="notice">
              그 사이 WAF 정책이나 정상 요청 기준이 바뀌어, 승인한 대응안을 적용하지 않고 규칙을 다시 정했습니다. 다시
              승인해야 적용됩니다.
            </p>
          )}
          {targetChanged && <p className="notice notice-error">검증 이후 대상 자산이 바뀌어 반려만 할 수 있습니다.</p>}
          {role === "SECURITY_OPERATOR" ? (
            <DecisionForm
              key={plan.id}
              csrf={csrf}
              planId={plan.id}
              targetChanged={targetChanged}
              onDecided={onDecided}
              onSessionEnded={onSessionEnded}
            />
          ) : (
            <p className="notice">감사자 계정에는 결정 권한이 없습니다.</p>
          )}
        </section>
      )}

      <section className="section" aria-labelledby="history-title">
        <h3 id="history-title">기록</h3>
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
                    <strong>{describe(entry)}</strong> <span className="who">· {actorLabel(entry.actor)}</span>
                  </span>
                  {(decision || entry.reason) && (
                    <span className="muted">
                      {[decision && actionLabel(decision), entry.reason && reasonLabel(entry.actor, entry.reason)]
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

function describe(entry: HistoryEntry): string {
  if (entry.fromState && entry.toState) {
    return `${stateLabel[entry.fromState]} → ${stateLabel[entry.toState]}`;
  }
  return actionLabel(entry.action);
}

/** 지금 대응안이 승인한 것을 적용하지 않고 다시 정한 것인지. 이유를 알리지 않으면 승인이 먹지 않은 것처럼 보인다. */
function plannedAgain(history: HistoryEntry[]): boolean {
  return [...history].reverse().find((e) => e.toState === "PROPOSED")?.fromState === "APPLYING";
}

/** 사람 판단이 필요해진 마지막 전이의 사유. */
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
      <h3 id="manual-title">사람 판단 필요 사유</h3>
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

/** 승인하면 WAF에서 바뀌는 것. 모델이 쓴 대응안과 섞이지 않게 구역을 나눈다. */
function ChangeSection({ change }: { change: RuleChange }) {
  const rows = [
    ...change.ruleIds.map((id) => ({ id, result: <strong>{ruleChangeLabel[change.action]}</strong> })),
    ...change.keptRuleIds.map((id) => ({
      id,
      result: <span className="muted">그대로 둠(정상 요청에도 걸림)</span>,
    })),
  ];
  return (
    <section className="section" aria-labelledby="change-title">
      <h3 id="change-title">
        WAF에서 바꿀 규칙 <span className="heading-note">WAF 로그로 계산</span>
      </h3>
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
        <h3 id="plan-title">대응안</h3>
        <p className="muted">분석 결과 없음</p>
      </section>
    );
  }
  const analysis = plan.analysis;
  return (
    <section className="section" aria-labelledby="plan-title">
      <div className="section-head">
        <h3 id="plan-title">
          대응안 <span className="heading-note">모델 출력</span>
        </h3>
        <span className="hint num">받은 시각 {formatDateTime(plan.receivedAt)}</span>
      </div>
      {analysis ? (
        <>
          <dl className="facts">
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
                <dd>{riskLabel[analysis.riskLevel]}</dd>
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
                      <td>{finding.value}</td>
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
