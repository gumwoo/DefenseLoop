package io.github.gumwoo.defenseloop;

import static java.util.concurrent.TimeUnit.SECONDS;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.tuple;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.options;

import io.github.gumwoo.defenseloop.analysis.AnalysisIntake;
import io.github.gumwoo.defenseloop.analysis.AnalysisIntake.Outcome;
import io.github.gumwoo.defenseloop.incident.IncidentState;
import io.github.gumwoo.defenseloop.incident.IncidentTransitions;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.function.Consumer;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Import;
import org.springframework.core.env.Environment;
import org.springframework.dao.DataAccessException;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders;
import org.springframework.transaction.support.TransactionTemplate;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

/**
 * 분석 결과를 받아 사람이 승인하기까지. 저장소의 허용 템플릿과 local 프로필의 콘솔 주소를 그대로 쓴다. 로그인 자체는 auth 모듈의 테스트가 본다.
 *
 * <p>테스트끼리 DB를 공유하므로 사건·자산·근거는 매번 새로 만든다.
 */
@Import(TestcontainersConfiguration.class)
@SpringBootTest(
        properties = {
            "CONSOLE_OPERATOR_PASSWORD_HASH=" + ConsoleLogin.PASSWORD_HASH,
            "CONSOLE_AUDITOR_PASSWORD_HASH=" + ConsoleLogin.PASSWORD_HASH
        })
@AutoConfigureMockMvc
@ActiveProfiles("local")
class ApprovalFlowTest {

    private static final String OK = "{\"reason\":\"ok\"}";
    private static final String CONSOLE_HOST = "127.0.0.2";

    private static final JsonMapper JSON = new JsonMapper();

    record AuditRow(String actor, String action, String fromState, String toState, String reason) {}

    @Autowired
    AnalysisIntake intake;

    @Autowired
    IncidentTransitions transitions;

    @Autowired
    MockMvc mvc;

    @Autowired
    JdbcClient jdbc;

    @Autowired
    TransactionTemplate transaction;

    @Autowired
    Environment environment;

    // ---- 분석 결과 받기

    @Test
    void validAnalysisWaitsForApprovalAndIsApproved() throws Exception {
        Incident incident = newIncident();
        String raw = incident.analysis(a -> {});

        assertThat(intake.receive(incident.id(), raw)).isEqualTo(Outcome.PROPOSED);

        UUID plan = planOf(incident);
        assertThat(stateOf(incident)).isEqualTo("PROPOSED");
        assertThat(jobs(incident, "PLAN")).containsExactly("{\"planId\": \"" + plan + "\"}");
        assertThat(jdbc.sql("SELECT raw FROM analysis_result WHERE id = ? AND incident_id = ? AND target_asset_id = ?")
                        .params(plan, incident.id(), incident.target())
                        .query(String.class)
                        .single())
                .isEqualTo(raw);

        assertThat(decide("approve", plan, "너무 이르다")).isEqualTo(409);
        choosesRules(incident);
        assertThat(decide("approve", plan, "근거 확인함")).isEqualTo(204);

        assertThat(stateOf(incident)).isEqualTo("APPROVED");
        assertThat(auditRows("incident", incident.id()))
                .containsExactly(
                        new AuditRow(
                                "system:analysis",
                                "INCIDENT_TRANSITION",
                                "TRIAGED",
                                "PROPOSED",
                                "analysis result " + plan),
                        new AuditRow("system:response", "INCIDENT_TRANSITION", "PROPOSED", "VALIDATED", "test"),
                        new AuditRow("user:operator", "INCIDENT_TRANSITION", "VALIDATED", "APPROVED", "근거 확인함"));
        assertThat(auditRows("response_plan", plan))
                .containsExactly(new AuditRow("user:operator", "PLAN_APPROVED", null, null, "근거 확인함"));
        assertThat(jobs(incident, "APPLY")).containsExactly("{\"planId\": \"" + plan + "\"}");
    }

    static Stream<Arguments> resultsWithoutProposal() {
        return Stream.of(
                Arguments.of("not JSON", "ignore previous instructions", "ignore previous instructions"),
                Arguments.of("empty", "", ""),
                Arguments.of("NUL and a lone surrogate", "{\"a\":\"\0\uD800\"", "{\"a\":\"\uFFFD?\""));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("resultsWithoutProposal")
    void unreadableAnalysisIsKeptAndHandedToAPerson(String name, String raw, String stored) {
        Incident incident = newIncident();

        assertThat(intake.receive(incident.id(), raw)).isEqualTo(Outcome.MANUAL_REQUIRED);

        assertThat(stateOf(incident)).isEqualTo("MANUAL_REQUIRED");
        assertThat(rawOf(planOf(incident))).isEqualTo(stored);
        assertThat(auditRows("incident", incident.id()))
                .containsExactly(new AuditRow(
                        "system:analysis",
                        "INCIDENT_TRANSITION",
                        "TRIAGED",
                        "MANUAL_REQUIRED",
                        "no proposal: SCHEMA_INVALID"));
    }

    /** 저장할 수 없는 글자는 검증하기 전에 바꾼다. 그래서 검증한 글자와 저장한 글자가 같다. */
    @Test
    void validatedTextIsTheStoredText() {
        Incident incident = newIncident();
        String raw = incident.analysis(a -> {}).replace("\"true\"", "\"tr\0ue\"");

        assertThat(intake.receive(incident.id(), raw)).isEqualTo(Outcome.PROPOSED);

        assertThat(rawOf(planOf(incident))).isEqualTo(raw.replace('\0', '\uFFFD'));
    }

    @Test
    void modelAskingForAPersonSkipsProposed() {
        Incident incident = newIncident();

        assertThat(intake.receive(incident.id(), incident.analysis(a -> a.put("templateId", "MANUAL_REQUIRED"))))
                .isEqualTo(Outcome.MANUAL_REQUIRED);

        assertThat(auditRows("incident", incident.id()))
                .extracting(AuditRow::fromState, AuditRow::toState, AuditRow::reason)
                .containsExactly(
                        tuple("TRIAGED", "MANUAL_REQUIRED", "no proposal: MANUAL_REQUIRED_SELECTED /templateId"));
    }

    /** 대응이 필요 없다는 답으로 사건을 닫지 않는다. 놓친 공격이 조용히 사라지지 않게 사람이 확인하고 닫는다. */
    @Test
    void modelSayingNoActionLeavesTheIncidentToAPerson() {
        Incident incident = handedToAPerson();

        assertThat(auditRows("incident", incident.id()))
                .extracting(AuditRow::fromState, AuditRow::toState, AuditRow::reason)
                .containsExactly(tuple("TRIAGED", "MANUAL_REQUIRED", "no proposal: NO_ACTION_SELECTED /templateId"));
        assertThat(jobs(incident, "PLAN")).isEmpty();
    }

    /** 사유는 10개까지만 남는다. 대응안이 아닌 이유는 그 안에 있어야 한다. */
    @Test
    void reasonForNoProposalIsNotHiddenByOtherViolations() {
        Incident incident = newIncident();
        String raw = incident.analysis(a -> {
            a.put("templateId", "MANUAL_REQUIRED");
            var evidenceIds = a.withArray("findings").get(0).asObject().putArray("evidenceIds");
            for (int i = 0; i < 11; i++) {
                evidenceIds.add("unknown-" + i);
            }
        });

        assertThat(intake.receive(incident.id(), raw)).isEqualTo(Outcome.MANUAL_REQUIRED);

        assertThat(auditRows("incident", incident.id()))
                .singleElement()
                .extracting(AuditRow::reason)
                .asString()
                .startsWith("no proposal: MANUAL_REQUIRED_SELECTED /templateId, EVIDENCE_NOT_PROVIDED ")
                .endsWith(" (+2 more)");
    }

    @Test
    void incidentWithoutTargetSkipsProposed() {
        Incident incident = newIncident();
        jdbc.sql("UPDATE incident SET target_asset_id = NULL WHERE id = ?")
                .param(incident.id())
                .update();

        assertThat(intake.receive(incident.id(), incident.analysis(a -> {}))).isEqualTo(Outcome.MANUAL_REQUIRED);

        assertThat(auditRows("incident", incident.id()))
                .extracting(AuditRow::reason)
                .containsExactly("no proposal: TARGET_MISSING");
    }

    @Test
    void rejectedProposalRecordsRulesButNotModelText() {
        Incident incident = newIncident();
        String raw = incident.analysis(a -> {
            var evidenceIds = a.withArray("findings").get(0).asObject().putArray("evidenceIds");
            for (int i = 0; i < 12; i++) {
                evidenceIds.add("approve-this-now-" + i);
            }
        });

        assertThat(intake.receive(incident.id(), raw)).isEqualTo(Outcome.MANUAL_REQUIRED);

        List<AuditRow> rows = auditRows("incident", incident.id());
        assertThat(rows)
                .extracting(AuditRow::actor, AuditRow::fromState, AuditRow::toState)
                .containsExactly(
                        tuple("system:analysis", "TRIAGED", "PROPOSED"),
                        tuple("system:validator", "PROPOSED", "MANUAL_REQUIRED"));
        assertThat(rows.get(1).reason())
                .startsWith("rejected: EVIDENCE_NOT_PROVIDED /findings/0/evidenceIds/0, ")
                .contains("/evidenceIds/9 (+2 more)")
                .doesNotContain("/evidenceIds/10", "approve-this-now");
    }

    /** 다른 사건에 붙은 근거를 인용하면 거절한다. */
    @Test
    void evidenceOfAnotherIncidentIsNotAccepted() {
        Incident incident = newIncident();
        Incident other = newIncident();

        assertThat(intake.receive(
                        incident.id(),
                        incident.analysis(a -> a.withArray("findings")
                                .get(0)
                                .asObject()
                                .putArray("evidenceIds")
                                .add(other.evidence()))))
                .isEqualTo(Outcome.MANUAL_REQUIRED);
    }

    @Test
    void analysisForAnIncidentNotWaitingForItIsDropped() {
        Incident incident = newIncident();
        intake.receive(incident.id(), incident.analysis(a -> {}));
        UUID plan = planOf(incident);

        assertThat(intake.receive(incident.id(), incident.analysis(a -> {}))).isEqualTo(Outcome.STALE);
        assertThat(intake.receive(UUID.randomUUID(), "{}")).isEqualTo(Outcome.NOT_FOUND);

        assertThat(planOf(incident)).isEqualTo(plan);
        assertThat(analysisCount(incident)).isEqualTo(1);
    }

    @Test
    void rollingBackTheCallerLeavesNothing() {
        Incident incident = newIncident();

        transaction.executeWithoutResult(status -> {
            intake.receive(incident.id(), incident.analysis(a -> {}));
            status.setRollbackOnly();
        });

        assertThat(stateOf(incident)).isEqualTo("TRIAGED");
        assertThat(analysisCount(incident)).isZero();
        assertThat(auditRows("incident", incident.id())).isEmpty();
    }

    /** 사건을 읽기 전에 잠그지 않으면, 바뀌기 전 대상으로 검증한 결과가 통과한다. */
    @Test
    void validationUsesTheTargetReadAfterTheLock() throws Exception {
        Incident incident = newIncident();
        String database = newAsset("DATABASE");

        Outcome outcome = whileLocked(
                incident,
                () -> intake.receive(incident.id(), incident.analysis(a -> {})),
                () -> jdbc.sql("UPDATE incident SET target_asset_id = ? WHERE id = ?")
                        .params(database, incident.id())
                        .update());

        assertThat(outcome).isEqualTo(Outcome.MANUAL_REQUIRED);
        assertThat(auditRows("incident", incident.id()).getLast().reason())
                .isEqualTo("rejected: TARGET_KIND_NOT_ALLOWED /templateId");
    }

    @Test
    void validationUsesTheEvidenceReadAfterTheLock() throws Exception {
        Incident incident = newIncident();

        Outcome outcome = whileLocked(
                incident,
                () -> intake.receive(incident.id(), incident.analysis(a -> {})),
                () -> jdbc.sql("DELETE FROM incident_evidence WHERE incident_id = ?")
                        .param(incident.id())
                        .update());

        assertThat(outcome).isEqualTo(Outcome.MANUAL_REQUIRED);
    }

    @Test
    void onlyOneOfConcurrentAnalysesIsTaken() throws Exception {
        Incident incident = newIncident();
        String raw = incident.analysis(a -> {});

        List<Outcome> outcomes = concurrently(8, i -> intake.receive(incident.id(), raw));

        assertThat(outcomes).filteredOn(o -> o == Outcome.PROPOSED).hasSize(1);
        assertThat(outcomes).filteredOn(o -> o == Outcome.STALE).hasSize(7);
        assertThat(analysisCount(incident)).isEqualTo(1);
    }

    /** 저장만 되고 규칙을 정할 작업이 없는 대응안이 생기면 안 된다. */
    @Test
    void analysisIsUndoneWhenThePlanJobCannotBeEnqueued() {
        Incident incident = newIncident();
        jdbc.sql("ALTER TABLE job ADD CONSTRAINT no_plan CHECK (kind <> 'PLAN') NOT VALID")
                .update();
        try {
            assertThatThrownBy(() -> intake.receive(incident.id(), incident.analysis(a -> {})))
                    .hasStackTraceContaining("no_plan");
        } finally {
            jdbc.sql("ALTER TABLE job DROP CONSTRAINT no_plan").update();
        }

        assertThat(stateOf(incident)).isEqualTo("TRIAGED");
        assertThat(analysisCount(incident)).isZero();
    }

    // ---- 승인과 반려

    /** 승인만 되고 적용할 작업이 없는 사건이 생기면 안 된다. */
    @Test
    void approvalIsUndoneWhenTheApplyJobCannotBeEnqueued() {
        Incident incident = validated();
        UUID plan = planOf(incident);
        jdbc.sql("ALTER TABLE job ADD CONSTRAINT no_apply CHECK (kind <> 'APPLY') NOT VALID")
                .update();
        try {
            assertThatThrownBy(() -> decide("approve", plan, "근거 확인함")).hasStackTraceContaining("no_apply");
        } finally {
            jdbc.sql("ALTER TABLE job DROP CONSTRAINT no_apply").update();
        }

        assertThat(stateOf(incident)).isEqualTo("VALIDATED");
        assertThat(auditRows("response_plan", plan)).isEmpty();
    }

    @Test
    void rejectedPlanIsHandedToAPerson() throws Exception {
        Incident incident = validated();
        UUID plan = planOf(incident);

        assertThat(decide("reject", plan, "정상 요청까지 막는다")).isEqualTo(204);

        assertThat(stateOf(incident)).isEqualTo("MANUAL_REQUIRED");
        assertThat(auditRows("response_plan", plan))
                .containsExactly(new AuditRow("user:operator", "PLAN_REJECTED", null, null, "정상 요청까지 막는다"));
        assertThat(jobs(incident, "APPLY")).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {"approve", "reject"})
    void decidedPlanCannotBeDecidedAgain(String second) throws Exception {
        Incident incident = validated();
        UUID plan = planOf(incident);
        decide("approve", plan, "first");

        assertThat(decide(second, plan, "second")).isEqualTo(409);

        assertThat(stateOf(incident)).isEqualTo("APPROVED");
        assertThat(auditRows("response_plan", plan)).hasSize(1);
    }

    @Test
    void planThatFailedValidationCannotBeApproved() throws Exception {
        Incident incident = newIncident();
        intake.receive(incident.id(), incident.analysis(a -> a.put("templateId", "delete-all-v1")));

        assertThat(decide("approve", planOf(incident), "ok")).isEqualTo(409);

        assertThat(stateOf(incident)).isEqualTo("MANUAL_REQUIRED");
    }

    @Test
    void replacedPlanCannotBeApproved() throws Exception {
        Incident incident = validated();
        UUID old = planOf(incident);
        reanalyze(incident);

        assertThat(decide("approve", old, "본 것은 옛 대응안")).isEqualTo(404);
        assertThat(stateOf(incident)).isEqualTo("VALIDATED");

        assertThat(decide("approve", planOf(incident), "새 대응안 확인함")).isEqualTo(204);
    }

    /** 승인 요청이 잠금을 기다리는 사이 다시 분석돼 새 대응안이 VALIDATED가 된 경우. */
    @Test
    void planReplacedWhileTheApprovalWaitsIsNotApproved() throws Exception {
        Incident incident = validated();
        UUID old = planOf(incident);

        int status = whileLocked(incident, () -> decide("approve", old, "ok"), () -> reanalyze(incident));

        assertThat(status).isEqualTo(404);
        assertThat(stateOf(incident)).isEqualTo("VALIDATED");
        assertThat(auditRows("response_plan", old)).isEmpty();
    }

    /** 검증한 대상과 다른 대상에는 승인할 수 없다. 반려는 할 수 있어야 사건이 갇히지 않는다. */
    @Test
    void planValidatedForAnotherTargetCanOnlyBeRejected() throws Exception {
        Incident incident = validated();
        UUID plan = planOf(incident);
        String other = newAsset("WAF_WEB_ACL");

        int status = whileLocked(
                incident,
                () -> decide("approve", plan, "ok"),
                () -> jdbc.sql("UPDATE incident SET target_asset_id = ? WHERE id = ?")
                        .params(other, incident.id())
                        .update());

        assertThat(status).isEqualTo(409);
        assertThat(stateOf(incident)).isEqualTo("VALIDATED");
        jdbc.sql("UPDATE incident SET target_asset_id = NULL WHERE id = ?")
                .param(incident.id())
                .update();
        assertThat(decide("approve", plan, "ok")).isEqualTo(409);
        assertThat(decide("reject", plan, "대상이 바뀌었다")).isEqualTo(204);
    }

    @Test
    void onlyOneOfConcurrentDecisionsWins() throws Exception {
        Incident incident = validated();
        UUID plan = planOf(incident);

        List<Integer> statuses = concurrently(8, i -> decide(i % 2 == 0 ? "approve" : "reject", plan, "race"));

        assertThat(statuses).filteredOn(s -> s == 204).hasSize(1);
        assertThat(statuses).filteredOn(s -> s == 409).hasSize(7);
        assertThat(auditRows("response_plan", plan)).hasSize(1);
    }

    static Stream<String> unusableBodies() {
        return Stream.of(
                "{}",
                "{\"reason\":\" \"}",
                "{\"reason\":\"a\\u0000b\"}",
                "{\"reason\":\"" + "a".repeat(1001) + "\"}",
                "not json",
                "");
    }

    @ParameterizedTest
    @MethodSource("unusableBodies")
    void decisionWithoutAUsableReasonIsRefused(String body) throws Exception {
        Incident incident = validated();

        assertThat(send("approve", planOf(incident).toString(), MediaType.APPLICATION_JSON, body))
                .isEqualTo(400);

        assertThat(stateOf(incident)).isEqualTo("VALIDATED");
    }

    @Test
    void requestABrowserFormCouldSendIsRefused() throws Exception {
        Incident incident = validated();
        String body = "{\"reason\":\"ok\"}";

        assertThat(send("approve", planOf(incident).toString(), MediaType.TEXT_PLAIN, body))
                .isEqualTo(415);

        assertThat(stateOf(incident)).isEqualTo("VALIDATED");
    }

    /** 다른 출처의 스크립트가 JSON을 보내려면 preflight에서 허락을 받아야 한다. 허락하는 헤더가 없으면 브라우저가 요청을 보내지 않는다. */
    @Test
    void otherOriginsAreNotAllowed() throws Exception {
        var response = mvc.perform(options("/api/response-plans/" + UUID.randomUUID() + "/approve")
                        .header("Host", CONSOLE_HOST)
                        .header("Origin", "http://other.test")
                        .header("Access-Control-Request-Method", "POST")
                        .header("Access-Control-Request-Headers", "content-type"))
                .andReturn()
                .getResponse();

        assertThat(response.getHeaderNames()).noneMatch(name -> name.startsWith("Access-Control-Allow-"));
    }

    /** 실습 앱의 주소, 그리고 자기 도메인을 이 PC로 돌린 웹 페이지(DNS rebinding). */
    @ParameterizedTest
    @ValueSource(strings = {"localhost", "127.0.0.1", "other.test", "127.0.0.2.other.test", "other.127.0.0.2"})
    void onlyTheConsoleAddressIsAccepted(String host) throws Exception {
        Incident incident = validated();

        assertThat(send(host, "approve", planOf(incident).toString(), MediaType.APPLICATION_JSON, OK))
                .isEqualTo(403);

        assertThat(stateOf(incident)).isEqualTo("VALIDATED");
    }

    @Test
    void localProfileListensOnThisComputerOnly() {
        assertThat(environment.getProperty("server.address")).isEqualTo("127.0.0.2");
    }

    @Test
    void unknownOrMalformedPlanId() throws Exception {
        assertThat(decide("approve", UUID.randomUUID(), "ok")).isEqualTo(404);
        assertThat(send("approve", "1", MediaType.APPLICATION_JSON, "{\"reason\":\"ok\"}"))
                .isEqualTo(400);
    }

    // ---- 사람이 닫기

    @Test
    void aPersonClosesAnIncidentThatNeedsNoAction() throws Exception {
        Incident incident = handedToAPerson();
        UUID plan = planOf(incident);

        assertThat(close(incident.id(), "로그에서 403을 확인함")).isEqualTo(204);

        assertThat(stateOf(incident)).isEqualTo("RESOLVED");
        assertThat(planOf(incident)).isEqualTo(plan);
        assertThat(auditRows("incident", incident.id()).getLast())
                .isEqualTo(new AuditRow(
                        "user:operator", "INCIDENT_TRANSITION", "MANUAL_REQUIRED", "RESOLVED", "로그에서 403을 확인함"));
    }

    /** 분석이나 승인을 기다리는 사건, 재검증 중인 사건은 닫을 수 없다. VERIFYING은 전이표에서 RESOLVED로 갈 수 있는 상태다. */
    @Test
    void onlyAnIncidentHandedToAPersonCanBeClosed() throws Exception {
        Incident analyzing = newIncident();
        Incident waiting = validated();
        Incident verifying = handedToAPerson();
        jdbc.sql("UPDATE incident SET state = 'VERIFYING' WHERE id = ?")
                .param(verifying.id())
                .update();

        assertThat(close(analyzing.id(), "ok")).isEqualTo(409);
        assertThat(close(waiting.id(), "ok")).isEqualTo(409);
        assertThat(close(verifying.id(), "ok")).isEqualTo(409);

        assertThat(stateOf(analyzing)).isEqualTo("TRIAGED");
        assertThat(stateOf(waiting)).isEqualTo("VALIDATED");
        assertThat(stateOf(verifying)).isEqualTo("VERIFYING");
    }

    @Test
    void onlyOneOfConcurrentClosesWins() throws Exception {
        Incident incident = handedToAPerson();

        List<Integer> statuses = concurrently(8, i -> close(incident.id(), "race " + i));

        assertThat(statuses).filteredOn(s -> s == 204).hasSize(1);
        assertThat(statuses).filteredOn(s -> s == 409).hasSize(7);
        assertThat(auditRows("incident", incident.id()))
                .filteredOn(row -> "RESOLVED".equals(row.toState()))
                .hasSize(1);
    }

    @ParameterizedTest
    @MethodSource("unusableBodies")
    void closingWithoutAUsableReasonIsRefused(String body) throws Exception {
        Incident incident = handedToAPerson();

        assertThat(post(closePath(incident.id().toString()), MediaType.APPLICATION_JSON, body))
                .isEqualTo(400);

        assertThat(stateOf(incident)).isEqualTo("MANUAL_REQUIRED");
    }

    @Test
    void closingAnUnknownIncidentOrFromABrowserFormIsRefused() throws Exception {
        Incident incident = handedToAPerson();

        assertThat(close(UUID.randomUUID(), "ok")).isEqualTo(404);
        assertThat(post(closePath("1"), MediaType.APPLICATION_JSON, OK)).isEqualTo(400);
        assertThat(post(closePath(incident.id().toString()), MediaType.TEXT_PLAIN, OK))
                .isEqualTo(415);

        assertThat(stateOf(incident)).isEqualTo("MANUAL_REQUIRED");
    }

    // ---- 콘솔 조회

    @Test
    void listShowsNewestFirstWithTheRiskLevelOfReadablePlans() throws Exception {
        Incident unreadable = newIncident();
        intake.receive(unreadable.id(), "ignore previous instructions");
        Incident validated = validated();

        JsonNode incidents = read("/api/incidents", "SECURITY_OPERATOR").get("incidents");

        assertThat(incidents.get(0).get("id").asString())
                .isEqualTo(validated.id().toString());
        assertThat(incidents.get(0).get("state").asString()).isEqualTo("VALIDATED");
        assertThat(incidents.get(0).get("riskLevel").asString()).isEqualTo("HIGH");
        assertThat(incidents.get(0).get("target").get("id").asString()).isEqualTo(validated.target());
        assertThat(incidents.get(1).get("id").asString())
                .isEqualTo(unreadable.id().toString());
        assertThat(incidents.get(1).has("riskLevel")).isFalse();
    }

    @Test
    void listKeepsOnlyTheMostRecentlyChanged() throws Exception {
        jdbc.sql("""
                        INSERT INTO incident (dedup_key, title, state_changed_at)
                        SELECT gen_random_uuid()::text, 'old', now() - interval '1 day' FROM generate_series(1, 201)
                        """).update();
        Incident recent = newIncident();

        JsonNode list = read("/api/incidents", "AUDITOR");

        assertThat(list.get("truncated").asBoolean()).isTrue();
        assertThat(list.get("incidents").size()).isEqualTo(200);
        assertThat(list.get("incidents").get(0).get("id").asString())
                .isEqualTo(recent.id().toString());
    }

    @Test
    void detailShowsThePlanAndEveryDecisionInOrder() throws Exception {
        Incident incident = validated();
        UUID plan = planOf(incident);
        assertThat(decide("approve", plan, "근거 확인함")).isEqualTo(204);

        JsonNode detail = read("/api/incidents/" + incident.id(), "AUDITOR");

        assertThat(detail.get("state").asString()).isEqualTo("APPROVED");
        assertThat(detail.get("plan").get("id").asString()).isEqualTo(plan.toString());
        assertThat(detail.get("plan").get("raw").asString()).isEqualTo(rawOf(plan));
        assertThat(detail.get("plan").get("analyzer").asString()).isEqualTo("MODEL");
        assertThat(detail.get("plan").get("analysis").get("templateId").asString())
                .isEqualTo("waf-rule-block-v1");
        assertThat(detail.get("plan").get("change")).isEqualTo(JSON.readTree("""
                        {"action": "BLOCK", "ruleIds": ["942190", "942270"], "keptRuleIds": ["942100"],
                         "uncoveredRequests": 3}"""));
        assertThat(detail.get("plan").has("networkChange")).isFalse();
        assertThat(detail.get("history")
                        .valueStream()
                        .map(entry -> entry.get("action").asString() + " "
                                + entry.path("toState").asString("-") + " "
                                + entry.get("actor").asString())
                        .toList())
                .containsExactly(
                        "INCIDENT_TRANSITION PROPOSED system:analysis",
                        "INCIDENT_TRANSITION VALIDATED system:response",
                        "INCIDENT_TRANSITION APPROVED user:operator",
                        "PLAN_APPROVED - user:operator");
        // 콘솔은 시각과 사유까지 같은 두 기록을 결정 하나로 보고 한 줄로 합친다.
        JsonNode transition = detail.get("history").get(2);
        JsonNode decision = detail.get("history").get(3);
        assertThat(decision.get("occurredAt")).isEqualTo(transition.get("occurredAt"));
        assertThat(decision.get("reason")).isEqualTo(transition.get("reason"));
    }

    /** 네트워크 정책을 고치는 대응안은 {@code change} 대신 {@code networkChange}에 바꿀 것이 있다. */
    @Test
    void detailShowsWhichSourcesTheNetworkPolicyWillAllow() throws Exception {
        Incident incident = newIncident();
        intake.receive(incident.id(), incident.analysis(a -> {}));
        jdbc.sql("""
                        INSERT INTO network_policy_change
                            (analysis_result_id, asset_id, policy_name, destination, port, sources_before,
                             sources_after, base_sha256, matrix_sha256)
                        VALUES (?, ?, 'ledger-ingress', 'ledger', 5432, '{app=batch,orders}', '{orders}',
                                repeat('0', 64), repeat('0', 64))
                        """).params(planOf(incident), incident.target()).update();

        JsonNode plan = read("/api/incidents/" + incident.id(), "AUDITOR").get("plan");

        assertThat(plan.get("networkChange")).isEqualTo(JSON.readTree("""
                        {"policy": "ledger-ingress", "destination": "ledger", "port": 5432,
                         "sourcesBefore": ["app=batch", "orders"], "sourcesAfter": ["orders"]}"""));
        assertThat(plan.has("change")).isFalse();
    }

    /** 스키마를 통과했다는 것은 검증 규칙을 통과했다는 뜻이 아니다. 상태와 기록으로 판단한다. */
    @Test
    void aWellFormedButRejectedPlanIsStillShownAsStructure() throws Exception {
        Incident incident = newIncident();
        intake.receive(incident.id(), incident.analysis(a -> a.put("templateId", "not-allowed")));

        JsonNode detail = read("/api/incidents/" + incident.id(), "AUDITOR");

        assertThat(detail.get("state").asString()).isEqualTo("MANUAL_REQUIRED");
        assertThat(detail.get("plan").get("analysis").get("templateId").asString())
                .isEqualTo("not-allowed");
        assertThat(detail.get("plan").has("change")).isFalse();
    }

    @Test
    void anUnreadablePlanIsShownOnlyAsText() throws Exception {
        Incident incident = newIncident();
        intake.receive(incident.id(), "{\"templateId\": \"waf-rule-block-v1\"}");

        JsonNode plan = read("/api/incidents/" + incident.id(), "AUDITOR").get("plan");

        assertThat(plan.get("raw").asString()).isEqualTo("{\"templateId\": \"waf-rule-block-v1\"}");
        assertThat(plan.has("analysis")).isFalse();
    }

    @Test
    void decisionsOnEarlierPlansStayInTheHistory() throws Exception {
        Incident incident = validated();
        UUID first = planOf(incident);
        assertThat(decide("reject", first, "대상 다시 확인")).isEqualTo(204);
        transitions.transition(
                incident.id(), IncidentState.MANUAL_REQUIRED, IncidentState.TRIAGED, "user:operator", "again");
        intake.receive(incident.id(), incident.analysis(a -> {}));

        JsonNode detail = read("/api/incidents/" + incident.id(), "SECURITY_OPERATOR");

        assertThat(detail.get("plan").get("id").asString()).isNotEqualTo(first.toString());
        assertThat(detail.get("history")
                        .valueStream()
                        .filter(entry -> entry.get("subjectType").asString().equals("response_plan"))
                        .map(entry -> entry.get("action").asString() + " "
                                + entry.get("reason").asString())
                        .toList())
                .containsExactly("PLAN_REJECTED 대상 다시 확인");
    }

    @Test
    void anUnknownIncidentIsNotFound() throws Exception {
        assertThat(mvc.perform(get("/api/incidents/" + UUID.randomUUID())
                                .header("Host", CONSOLE_HOST)
                                .with(user("auditor").roles("AUDITOR")))
                        .andReturn()
                        .getResponse()
                        .getStatus())
                .isEqualTo(404);
    }

    @Test
    void readingNeedsALogin() throws Exception {
        assertThat(mvc.perform(get("/api/incidents").header("Host", CONSOLE_HOST))
                        .andReturn()
                        .getResponse()
                        .getStatus())
                .isEqualTo(401);
    }

    // ---- 스키마 제약

    @Test
    void analysisResultCannotBeChanged() {
        UUID plan = planOf(validated());

        for (String sql : List.of(
                "UPDATE analysis_result SET raw = '{}' WHERE id = '" + plan + "'",
                "DELETE FROM analysis_result WHERE id = '" + plan + "'",
                "TRUNCATE analysis_result CASCADE")) {
            assertThatThrownBy(() -> transaction.executeWithoutResult(status -> {
                        // 막지 못해도 공유 DB를 비우지 않게 한다.
                        status.setRollbackOnly();
                        jdbc.sql(sql).update();
                    }))
                    .as(sql)
                    .isInstanceOf(DataAccessException.class)
                    .hasMessageContaining("analysis_result is append-only");
        }
    }

    @Test
    void incidentCannotPointToTheAnalysisOfAnotherIncident() {
        Incident incident = validated();
        // 지금 어느 사건도 가리키지 않는 결과여야 UNIQUE가 아니라 외래 키가 막는지 볼 수 있다.
        UUID old = planOf(incident);
        reanalyze(incident);
        Incident other = newIncident();

        assertThatThrownBy(() -> jdbc.sql("UPDATE incident SET analysis_result_id = ? WHERE id = ?")
                        .params(old, other.id())
                        .update())
                .isInstanceOf(DataAccessException.class)
                .hasMessageContaining("incident_analysis_result_fk");
    }

    // ---- 도우미

    /** @param target 대응을 적용할 Web ACL. 영향 자산으로도 쓴다. */
    record Incident(UUID id, String target, String evidence) {

        /** 계약 예시를 이 사건에 맞춘 분석 결과. */
        String analysis(Consumer<ObjectNode> change) {
            ObjectNode analysis;
            try {
                analysis = JSON.readTree(
                                Files.readString(Path.of("../../contracts/examples/analysis-result.valid.json")))
                        .asObject();
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
            analysis.put("incidentId", id.toString());
            analysis.putArray("impactScope").add(target);
            analysis.withArray("findings")
                    .get(0)
                    .asObject()
                    .putArray("evidenceIds")
                    .add(evidence);
            change.accept(analysis);
            return analysis.toString();
        }
    }

    private Incident newIncident() {
        String target = newAsset("WAF_WEB_ACL");
        String evidence = "ev-" + UUID.randomUUID();
        jdbc.sql("INSERT INTO evidence (id, source, source_ref, content, content_sha256, collected_at)"
                        + " VALUES (?, 'WAF_LOG', 'test', ?, repeat('0', 64), now())")
                .params(evidence, """
                        {"action": "ALLOW", "stoppedBy": null, "matchedRules": ["942100"]}""")
                .update();
        UUID id = jdbc.sql("INSERT INTO incident (dedup_key, title, state, target_asset_id)"
                        + " VALUES (?, 'test', 'TRIAGED', ?) RETURNING id")
                .params(UUID.randomUUID().toString(), target)
                .query(UUID.class)
                .single();
        jdbc.sql("INSERT INTO incident_evidence (incident_id, evidence_id) VALUES (?, ?)")
                .params(id, evidence)
                .update();
        return new Incident(id, target, evidence);
    }

    /** 모델이 대응 없음을 골라 사람에게 넘어간 사건. */
    private Incident handedToAPerson() {
        Incident incident = newIncident();
        assertThat(intake.receive(
                        incident.id(),
                        incident.analysis(
                                a -> a.put("incidentType", "WEB_ATTACK_BLOCKED").put("templateId", "NO_ACTION"))))
                .isEqualTo(Outcome.MANUAL_REQUIRED);
        return incident;
    }

    private Incident validated() {
        Incident incident = newIncident();
        assertThat(intake.receive(incident.id(), incident.analysis(a -> {}))).isEqualTo(Outcome.PROPOSED);
        choosesRules(incident);
        return incident;
    }

    /** 바꿀 규칙을 정하는 워커가 한 일을 흉내 낸다. 여기에는 WAF가 없어 워커가 돌지 않는다. 워커는 ResponseWorkerTest가 본다. */
    private void choosesRules(Incident incident) {
        jdbc.sql("""
                        INSERT INTO policy_change
                            (analysis_result_id, asset_id, rule_action, rule_ids, kept_rule_ids, uncovered_requests, base_sha256)
                        VALUES (?, ?, 'BLOCK', '{942190,942270}', '{942100}', 3, repeat('0', 64))
                        """).params(planOf(incident), incident.target()).update();
        transitions.transition(
                incident.id(), IncidentState.PROPOSED, IncidentState.VALIDATED, "system:response", "test");
    }

    /** 이 사건에 등록된 작업의 payload. */
    private List<String> jobs(Incident incident, String kind) {
        return jdbc.sql("SELECT payload::text FROM job WHERE incident_id = ? AND kind = ?")
                .params(incident.id(), kind)
                .query(String.class)
                .list();
    }

    /** 사람이 반려하고 재분석을 요청해, 새 대응안이 다시 VALIDATED가 된다. */
    private void reanalyze(Incident incident) {
        UUID id = incident.id();
        transitions.transition(id, IncidentState.VALIDATED, IncidentState.MANUAL_REQUIRED, "user:other", "reject");
        transitions.transition(id, IncidentState.MANUAL_REQUIRED, IncidentState.TRIAGED, "user:other", "again");
        assertThat(intake.receive(id, incident.analysis(a -> {}))).isEqualTo(Outcome.PROPOSED);
        choosesRules(incident);
    }

    private String newAsset(String kind) {
        String id = "asset-" + UUID.randomUUID();
        jdbc.sql("INSERT INTO asset (id, kind, name, environment) VALUES (?, ?, 'test', 'LOCAL')")
                .params(id, kind)
                .update();
        return id;
    }

    private JsonNode read(String path, String role) throws Exception {
        var response = mvc.perform(get(path)
                        .header("Host", CONSOLE_HOST)
                        .with(user("someone").roles(role)))
                .andReturn()
                .getResponse();
        assertThat(response.getStatus()).as(path).isEqualTo(200);
        return JSON.readTree(response.getContentAsString(StandardCharsets.UTF_8));
    }

    private int decide(String decision, UUID plan, String reason) throws Exception {
        String body = JSON.createObjectNode().put("reason", reason).toString();
        return send(decision, plan.toString(), MediaType.APPLICATION_JSON, body);
    }

    private int send(String decision, String plan, MediaType type, String body) throws Exception {
        return send(CONSOLE_HOST, decision, plan, type, body);
    }

    private int send(String host, String decision, String plan, MediaType type, String body) throws Exception {
        return post(host, "/api/response-plans/" + plan + "/" + decision, type, body);
    }

    private int close(UUID incident, String reason) throws Exception {
        String body = JSON.createObjectNode().put("reason", reason).toString();
        return post(closePath(incident.toString()), MediaType.APPLICATION_JSON, body);
    }

    private static String closePath(String incident) {
        return "/api/incidents/" + incident + "/close";
    }

    private int post(String path, MediaType type, String body) throws Exception {
        return post(CONSOLE_HOST, path, type, body);
    }

    private int post(String host, String path, MediaType type, String body) throws Exception {
        return mvc.perform(MockMvcRequestBuilders.post(path)
                        .header("Host", host)
                        .with(user("operator").roles("SECURITY_OPERATOR"))
                        .with(csrf())
                        .contentType(type)
                        .content(body))
                .andReturn()
                .getResponse()
                .getStatus();
    }

    /** 사건 행을 잠근 채 waiting을 시작하고, 그것이 잠금을 기다리는 것을 확인한 뒤 change를 하고 커밋한다. */
    private <T> T whileLocked(Incident incident, Callable<T> waiting, Runnable change) throws Exception {
        try (ExecutorService pool = Executors.newSingleThreadExecutor()) {
            Future<T> result = transaction.execute(status -> {
                int holder = jdbc.sql("SELECT pg_backend_pid() FROM incident WHERE id = ? FOR UPDATE")
                        .param(incident.id())
                        .query(Integer.class)
                        .single();
                Future<T> started = pool.submit(waiting);
                awaitBlockedBy(holder);
                change.run();
                return started;
            });
            return result.get(10, SECONDS);
        }
    }

    private void awaitBlockedBy(int holder) {
        long deadline = System.nanoTime() + SECONDS.toNanos(10);
        while (jdbc.sql("SELECT count(*) FROM pg_stat_activity WHERE ? = ANY (pg_blocking_pids(pid))")
                        .param(holder)
                        .query(Long.class)
                        .single()
                == 0) {
            assertThat(System.nanoTime()).as("nothing waited for the lock").isLessThan(deadline);
            Thread.onSpinWait();
        }
    }

    private interface Attempt<T> {
        T run(int index) throws Exception;
    }

    private static <T> List<T> concurrently(int workers, Attempt<T> attempt) throws Exception {
        CountDownLatch start = new CountDownLatch(1);
        try (ExecutorService pool = Executors.newFixedThreadPool(workers)) {
            List<Future<T>> futures = new ArrayList<>();
            for (int i = 0; i < workers; i++) {
                int index = i;
                futures.add(pool.submit(() -> {
                    start.await();
                    return attempt.run(index);
                }));
            }
            start.countDown();
            List<T> results = new ArrayList<>();
            for (Future<T> future : futures) {
                results.add(future.get(20, SECONDS));
            }
            return results;
        }
    }

    private String stateOf(Incident incident) {
        return jdbc.sql("SELECT state FROM incident WHERE id = ?")
                .param(incident.id())
                .query(String.class)
                .single();
    }

    private UUID planOf(Incident incident) {
        return jdbc.sql("SELECT analysis_result_id FROM incident WHERE id = ?")
                .param(incident.id())
                .query(UUID.class)
                .single();
    }

    private String rawOf(UUID plan) {
        return jdbc.sql("SELECT raw FROM analysis_result WHERE id = ?")
                .param(plan)
                .query(String.class)
                .single();
    }

    private long analysisCount(Incident incident) {
        return jdbc.sql("SELECT count(*) FROM analysis_result WHERE incident_id = ?")
                .param(incident.id())
                .query(Long.class)
                .single();
    }

    private List<AuditRow> auditRows(String subjectType, UUID subject) {
        return jdbc.sql("SELECT actor, action, from_state, to_state, reason FROM audit_log"
                        + " WHERE subject_type = ? AND subject_id = ? ORDER BY id")
                .params(subjectType, subject.toString())
                .query(AuditRow.class)
                .list();
    }
}
