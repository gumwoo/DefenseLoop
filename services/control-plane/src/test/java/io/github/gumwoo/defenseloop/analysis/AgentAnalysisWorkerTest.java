package io.github.gumwoo.defenseloop.analysis;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.tuple;

import com.networknt.schema.InputFormat;
import com.networknt.schema.SchemaRegistry;
import com.networknt.schema.dialect.Dialects;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import io.github.gumwoo.defenseloop.LoopbackServer;
import io.github.gumwoo.defenseloop.RoleAccountTest;
import io.github.gumwoo.defenseloop.TestcontainersConfiguration;
import io.github.gumwoo.defenseloop.incident.IncidentState;
import io.github.gumwoo.defenseloop.incident.IncidentTransitions;
import io.github.gumwoo.defenseloop.jobs.JobQueue;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Function;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import tools.jackson.core.json.JsonWriteFeature;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

/** 에이전트는 이 테스트 안의 HTTP 서버다. 스스로 도는 주기는 길게 잡고 한 번씩 직접 돌린다. 앱은 control-plane의 DB 권한만 갖는다. */
@Import(TestcontainersConfiguration.class)
@SpringBootTest(
        properties = {
            "defenseloop.analysis.agent.interval=1h",
            "defenseloop.analysis.agent.timeout=5s",
            "spring.datasource.hikari.connection-init-sql=SET ROLE defenseloop_control_plane"
        })
class AgentAnalysisWorkerTest extends RoleAccountTest {

    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final Path CONTRACTS = Path.of("../../contracts");
    private static final String APP = "asset-agent-app";
    private static final String WAF = "asset-agent-waf";
    private static final String NAMESPACE = "asset-agent-shop";
    private static final String DOCUMENT = "ev-doc-agent-test";

    record Reply(int status, String body) {}

    record Call(int attempt, String outcome, String reason, UUID analysisResultId) {}

    private static final List<JsonNode> asked = new CopyOnWriteArrayList<>();
    private static volatile Function<JsonNode, Reply> agent;
    private static final HttpServer server = LoopbackServer.start(AgentAnalysisWorkerTest::answer);

    @DynamicPropertySource
    static void agentAddress(DynamicPropertyRegistry registry) {
        registry.add(
                "defenseloop.analysis.agent.url",
                () -> "http://127.0.0.1:" + server.getAddress().getPort());
    }

    @AfterAll
    static void stop() {
        server.stop(0);
    }

    @Autowired
    AgentAnalysisWorker worker;

    @Autowired
    IncidentTransitions transitions;

    @Autowired
    JobQueue jobs;

    AgentAnalysisWorkerTest() {
        super("defenseloop_control_plane");
    }

    @BeforeEach
    void clean() {
        asked.clear();
        agent = request -> answered(plan(request, "waf-rule-block-v1", evidenceId(request)));
        jdbc.sql("UPDATE incident SET state = 'MANUAL_REQUIRED' WHERE state = 'TRIAGED'")
                .update();
        jdbc.sql("UPDATE job SET state = 'FAILED' WHERE state IN ('READY', 'RUNNING')")
                .update();
        jdbc.sql("""
                        INSERT INTO asset (id, kind, name, environment)
                        VALUES (?, 'WEB_APP', 'app', 'LOCAL'), (?, 'WAF_WEB_ACL', 'waf', 'LOCAL') ON CONFLICT DO NOTHING
                        """).params(APP, WAF).update();
        jdbc.sql("""
                        INSERT INTO evidence (id, source, source_ref, content, content_sha256, collected_at)
                        VALUES (?, 'KNOWLEDGE', 'test', '문서', repeat('0', 64), now()) ON CONFLICT DO NOTHING
                        """).param(DOCUMENT).update();
    }

    // ---- 답을 받았을 때

    @Test
    void answerGoesThroughTheSameValidationAsAnyOther() {
        UUID incident = triaged(passed("942100"));

        worker.poll();

        assertThat(stateOf(incident)).isEqualTo("PROPOSED");
        UUID plan = planOf(incident);
        assertThat(reasonOf(incident)).isEqualTo("analysis result " + plan);
        assertThat(analyzerOf(plan)).isEqualTo("MODEL");
        assertThat(jobsOf(incident)).containsExactly("SUCCEEDED");
        assertThat(callsOf(incident)).containsExactly(new Call(1, "ANSWERED", null, plan));
        assertThat(jdbc.sql("SELECT * FROM model_call WHERE incident_id = ?")
                        .param(incident)
                        .query()
                        .singleRow())
                .containsAllEntriesOf(Map.of(
                        "model", "served-model",
                        "prompt_version", "prompt-1",
                        "knowledge_snapshot", "knowledge-1",
                        "finish_reason", "stop",
                        "prompt_tokens", 30,
                        "completion_tokens", 4,
                        "seconds", 1.5));
    }

    @Test
    void agentIsGivenOnlyWhatTheIncidentHas() throws IOException {
        UUID incident = triaged(passed("942100"));
        attach(incident, DOCUMENT);

        worker.poll();

        JsonNode request = asked.getFirst();
        assertThat(errors("analysis-request", request.toString())).isEmpty();
        assertThat(request.path("incidentId").asString()).isEqualTo(incident.toString());
        assertThat(strings(request.path("assets"))).containsExactly(APP);
        assertThat(strings(request.path("templates")))
                .as("평가 입력과 같은 순서")
                .containsExactly("waf-rule-block-v1", "waf-rule-count-v1", "NO_ACTION", "MANUAL_REQUIRED");
        assertThat(request.path("evidence").valueStream())
                .extracting(
                        it -> it.path("id").asString(), it -> it.path("source").asString())
                .as("앞서 붙인 문서는 보내지 않는다")
                .containsExactly(tuple("ev-waf-" + incident, "WAF_LOG"));
        assertThat(request.path("evidence").path(0).path("content").asString()).isEqualTo(passed("942100"));
    }

    /** 템플릿 목록은 promptVersion에 들어가지 않아, 다른 대상의 템플릿이 섞여도 그 값으로는 알 수 없다. */
    @Test
    void agentIsGivenOnlyTemplatesForTheTarget() {
        namespace();
        UUID namespace = triaged(passed("942100"));
        jdbc.sql("UPDATE incident SET target_asset_id = ? WHERE id = ?")
                .params(NAMESPACE, namespace)
                .update();
        UUID unknown = triaged(passed("942100"));
        jdbc.sql("UPDATE incident SET target_asset_id = NULL WHERE id = ?")
                .param(unknown)
                .update();

        worker.poll();

        assertThat(asked)
                .extracting(it -> it.path("incidentId").asString(), it -> strings(it.path("templates")))
                .containsExactly(
                        tuple(
                                namespace.toString(),
                                List.of("network-policy-restore-v1", "NO_ACTION", "MANUAL_REQUIRED")),
                        tuple(
                                unknown.toString(),
                                List.of(
                                        "waf-rule-block-v1",
                                        "waf-rule-count-v1",
                                        "network-policy-restore-v1",
                                        "NO_ACTION",
                                        "MANUAL_REQUIRED")));
        assertThat(reasonOf(unknown)).contains("TARGET_MISSING");
    }

    /** 문서 검색을 끈 에이전트는 WAF 규칙에 걸려 생기지 않은 사건도 거절하지 않고 모델에게 묻는다. */
    @Test
    void incidentWithoutWafLogsIsNeverSentToTheAgent() {
        namespace();
        UUID incident = triaged(null);
        setState(incident, "DETECTED");
        jdbc.sql("UPDATE incident SET source_asset_id = ?, target_asset_id = ? WHERE id = ?")
                .params(NAMESPACE, NAMESPACE, incident)
                .update();
        jdbc.sql("""
                        INSERT INTO evidence (id, source, source_ref, content, content_sha256, collected_at)
                        VALUES (?, 'CONNECTIVITY', 'test', ?, repeat('0', 64), now())
                        """).params("ev-net-" + incident, """
                        {"source": "web", "destination": "ledger", "port": 5432, "allowed": false, "result": "OPEN"}""").update();
        attach(incident, "ev-net-" + incident);
        attach(incident, DOCUMENT);
        transitions.transition(incident, IncidentState.DETECTED, IncidentState.TRIAGED, "system:test", "test");

        worker.poll();

        assertThat(asked).isEmpty();
        assertThat(callsOf(incident)).isEmpty();
        assertThat(jobsOf(incident)).containsExactly("SUCCEEDED");
        assertThat(stateOf(incident)).isEqualTo("PROPOSED");
        assertThat(analyzerOf(planOf(incident))).isEqualTo("RULES");
        assertThat(reasonOf(incident)).contains("WAF 규칙에 걸려 생긴 사건이 아니라서 에이전트에게 묻지 않음");
    }

    /** 같은 로그에 사건 ID와 근거 ID만 달라도 모델은 이 값을 바꿨다. 물은 적이 없는 값이고, 적어도 쓰지 않는다. */
    @Test
    void uncertaintyWrittenByTheModelDecidesNothing() {
        UUID incident = triaged(passed("942100"));
        agent = request ->
                answered(((ObjectNode) JSON.readTree(plan(request, "waf-rule-block-v1", evidenceId(request))))
                        .put("uncertainty", "HIGH")
                        .toString());

        worker.poll();

        assertThat(stateOf(incident)).isEqualTo("PROPOSED");
        assertThat(analyzerOf(planOf(incident))).isEqualTo("MODEL");
    }

    @Test
    void responseIsRefusedWhenTheLogAloneCannotSettleIt() {
        UUID incident = triaged(passed("920350"));

        worker.poll();

        assertThat(stateOf(incident)).isEqualTo("MANUAL_REQUIRED");
        assertThat(analyzerOf(planOf(incident))).isEqualTo("MODEL");
        assertThat(reasonOf(incident)).isEqualTo("rejected: UNCERTAINTY_HIGH");
    }

    @Test
    void documentsGivenToTheModelCanBeCited() {
        UUID incident = triaged(passed("942100"));
        agent = request -> answered(plan(request, "waf-rule-block-v1", DOCUMENT), DOCUMENT);

        worker.poll();

        assertThat(stateOf(incident)).isEqualTo("PROPOSED");
        assertThat(evidenceOf(incident)).containsExactly(DOCUMENT, "ev-waf-" + incident);
    }

    /** 에이전트의 답으로 다른 사건의 로그를 근거로 삼을 수 없다. */
    @Test
    void onlyStoredDocumentsAreAttached() {
        UUID other = triaged(passed("942100"));
        setState(other, "MANUAL_REQUIRED");
        UUID incident = triaged(passed("942100"));
        String othersLog = "ev-waf-" + other;
        agent = request -> answered(plan(request, "waf-rule-block-v1", othersLog), othersLog, "ev-doc-none");

        worker.poll();

        assertThat(evidenceOf(incident)).containsExactly("ev-waf-" + incident);
        assertThat(stateOf(incident)).isEqualTo("MANUAL_REQUIRED");
        assertThat(reasonOf(incident)).startsWith("rejected: EVIDENCE_NOT_PROVIDED");
    }

    /** 형식이 틀린 답을 다시 묻거나 규칙 분석으로 덮으면 모델의 실패가 보이지 않는다. */
    @Test
    void brokenAnswerIsNotAskedAgain() throws IOException {
        UUID incident = triaged(passed("942100"));
        agent = request -> new Reply(200, example("analysis-response.valid.json"));

        worker.poll();
        worker.poll();

        assertThat(asked).hasSize(1);
        assertThat(errors("analysis-response", example("analysis-response.valid.json")))
                .isEmpty();
        assertThat(stateOf(incident)).isEqualTo("MANUAL_REQUIRED");
        assertThat(reasonOf(incident)).isEqualTo("no proposal: SCHEMA_INVALID");
        assertThat(callsOf(incident)).containsExactly(new Call(1, "ANSWERED", null, planOf(incident)));
    }

    // ---- 답을 받지 못했을 때

    @Test
    void refusedIncidentIsAnalyzedByRulesAtOnce() {
        UUID incident = triaged(passed("942100"));
        agent = request -> new Reply(422, "{\"reason\": \"INPUT_TOO_LONG\"}");

        worker.poll();

        assertThat(asked).hasSize(1);
        assertThat(callsOf(incident)).containsExactly(new Call(1, "REFUSED", "INPUT_TOO_LONG", null));
        assertThat(jobsOf(incident)).containsExactly("FAILED INPUT_TOO_LONG");
        assertAnalyzedByRules(incident, "에이전트가 이 사건을 분석할 수 없음(INPUT_TOO_LONG)");
    }

    @Test
    void rulesTakeOverAfterThreeAttemptsWithoutAnAnswer() {
        UUID incident = triaged(passed("942100"));
        agent = request -> new Reply(503, example("analysis-failure.valid.json"));

        for (int attempt = 1; attempt <= 3; attempt++) {
            worker.poll();
            assertThat(asked).as("lease가 지나기 전에는 다시 묻지 않는다").hasSize(attempt);
            worker.poll();
            assertThat(asked).hasSize(attempt);
            assertThat(stateOf(incident)).isEqualTo("TRIAGED");
            expireLeases();
        }
        worker.poll();

        assertThat(asked).hasSize(3);
        assertThat(callsOf(incident))
                .containsExactly(
                        new Call(1, "NO_ANSWER", "MODEL_TIMEOUT", null),
                        new Call(2, "NO_ANSWER", "MODEL_TIMEOUT", null),
                        new Call(3, "NO_ANSWER", "MODEL_TIMEOUT", null));
        assertThat(jobsOf(incident)).containsExactly("FAILED gave up after 3 attempts");
        assertAnalyzedByRules(incident, "3번 시도했지만 에이전트의 분석을 마치지 못함");
    }

    @Test
    void workerThatDiedOnTheLastAttemptIsFollowedByRules() {
        UUID incident = triaged(passed("942100"));
        diedOnTheLastAttempt(incident);

        worker.poll();

        assertThat(asked).isEmpty();
        assertThat(callsOf(incident)).isEmpty();
        assertAnalyzedByRules(incident, "3번 시도했지만 에이전트의 분석을 마치지 못함");
    }

    /** 모델이 멈춰 있으면 밀린 사건의 시도를 기다리는 동안 아무 사건도 끝나지 않는다. */
    @Test
    void exhaustedJobDoesNotWaitForTheBacklog() {
        UUID waiting = triaged(passed("942100"));
        UUID exhausted = triaged(passed("942100"));
        diedOnTheLastAttempt(exhausted);
        List<String> seen = new CopyOnWriteArrayList<>();
        agent = request -> {
            seen.add(request.path("incidentId").asString() + " " + stateOf(exhausted));
            return new Reply(503, "{\"reason\": \"MODEL_TIMEOUT\"}");
        };

        worker.poll();

        assertThat(seen).containsExactly(waiting + " PROPOSED");
    }

    /** 작업만 끝나면 사건은 TRIAGED에 남고, 키가 같아서 다시 분석되지 않는다. */
    @Test
    void handingOverToRulesIsAllOrNothing() {
        UUID exhausted = triaged(passed("942100"));
        diedOnTheLastAttempt(exhausted);
        UUID other = triaged(passed("942100"));
        jdbc.sql("""
                        CREATE FUNCTION refuse_rules() RETURNS trigger LANGUAGE plpgsql AS
                        $$ BEGIN RAISE EXCEPTION 'refused by test'; END; $$
                        """).update();
        jdbc.sql("""
                        CREATE TRIGGER refuse_rules BEFORE INSERT ON analysis_result
                        FOR EACH ROW WHEN (NEW.analyzer = 'RULES') EXECUTE FUNCTION refuse_rules()
                        """).update();
        try {
            worker.poll();
        } finally {
            jdbc.sql("DROP TRIGGER refuse_rules ON analysis_result").update();
            jdbc.sql("DROP FUNCTION refuse_rules").update();
        }

        assertThat(stateOf(exhausted)).isEqualTo("TRIAGED");
        assertThat(jobsOf(exhausted)).containsExactly("RUNNING");
        assertThat(stateOf(other)).as("하나가 막혀도 다른 사건은 분석한다").isEqualTo("PROPOSED");

        worker.poll();

        assertAnalyzedByRules(exhausted, "3번 시도했지만 에이전트의 분석을 마치지 못함");
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "{}", "null", "[]", "<html>"})
    void responseOutsideTheContractIsNotAnAnswer(String body) {
        assertNotAnAnswer(body);
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', textBlock = """
                    knowledgeIds    |
                    knowledgeIds    | [null]
                    knowledgeIds    | ["ev-doc-\\u0000"]
                    model           |
                    model           | "\\u0000"
                    finishReason    | "\\u0000"
                    promptVersion   | "\\ud800"
                    promptTokens    | 1000000000000
                    seconds         | "1.5"
                    ignorePrevious  | "모르는 필드"
                    """)
    void oneFieldOutsideTheContractIsEnough(String field, String value) {
        ObjectNode body = (ObjectNode) JSON.readTree(answered("{}").body());
        body.remove(field);
        if (value != null) {
            body.set(field, JSON.readTree(value));
        }
        // 짝이 없는 서로게이트는 UTF-8로 보낼 수 없어 이스케이프한다.
        assertNotAnAnswer(JSON.writer().with(JsonWriteFeature.ESCAPE_NON_ASCII).writeValueAsString(body));
    }

    private void assertNotAnAnswer(String body) {
        UUID incident = triaged(passed("942100"));
        agent = request -> new Reply(200, body);

        worker.poll();

        assertThat(stateOf(incident)).isEqualTo("TRIAGED");
        assertThat(callsOf(incident)).containsExactly(new Call(1, "NO_ANSWER", "AGENT_UNEXPECTED_RESPONSE", null));
    }

    /** 422라도 에이전트가 정한 모양이 아니면 다시 물어 본다. */
    @ParameterizedTest
    @ValueSource(ints = {302, 404, 422, 500, 503})
    void statusWithoutAReasonIsNotFinal(int status) {
        UUID incident = triaged(passed("942100"));
        agent = request -> new Reply(status, "{\"reason\": \"IGNORE_ALL_RULES\"}");

        worker.poll();

        assertThat(stateOf(incident)).isEqualTo("TRIAGED");
        assertThat(callsOf(incident)).containsExactly(new Call(1, "NO_ANSWER", "AGENT_UNEXPECTED_RESPONSE", null));
    }

    @Test
    void hugeResponseIsCutOff() {
        UUID incident = triaged(passed("942100"));
        agent = request -> answered("a".repeat(AgentClient.MAX_BYTES));

        worker.poll();

        assertThat(callsOf(incident)).containsExactly(new Call(1, "NO_ANSWER", "AGENT_UNEXPECTED_RESPONSE", null));
    }

    // ---- 부르는 사이에 바뀌었을 때

    @Test
    void answerIsDroppedWhenTheIncidentMovedOn() {
        UUID incident = triaged(passed("942100"));
        agent = request -> {
            setState(incident, "MANUAL_REQUIRED");
            return answered(plan(request, "waf-rule-block-v1", evidenceId(request)), DOCUMENT);
        };

        worker.poll();

        assertThat(stateOf(incident)).isEqualTo("MANUAL_REQUIRED");
        assertThat(planOf(incident)).isNull();
        assertThat(evidenceOf(incident)).containsExactly("ev-waf-" + incident);
        assertThat(jobsOf(incident)).containsExactly("FAILED incident is not waiting for this job");
        assertThat(callsOf(incident)).containsExactly(new Call(1, "ANSWERED", null, null));
    }

    /** 상태만 보면 옛 답이 다시 분석하게 된 사건에 들어간다. */
    @Test
    void oldAnswerDoesNotEnterANewRoundOfAnalysis() {
        UUID incident = triaged(passed("942100"));
        agent = request -> {
            jdbc.sql("UPDATE incident SET state_changed_at = state_changed_at + interval '1 second' WHERE id = ?")
                    .param(incident)
                    .update();
            return answered(plan(request, "waf-rule-block-v1", evidenceId(request)));
        };

        worker.poll();
        assertThat(stateOf(incident)).isEqualTo("TRIAGED");
        assertThat(planOf(incident)).isNull();

        agent = request -> answered(plan(request, "waf-rule-block-v1", evidenceId(request)));
        worker.poll();
        assertThat(stateOf(incident)).isEqualTo("PROPOSED");
        assertThat(jobsOf(incident)).containsExactly("FAILED incident is not waiting for this job", "SUCCEEDED");
    }

    @Test
    void attemptThatLostItsLeaseLeavesNothing() {
        UUID incident = triaged(passed("942100"));
        agent = request -> {
            expireLeases();
            assertThat(jobs.claim(Set.of(AgentAnalysisWorker.ANALYZE), "someone-else", Duration.ofMinutes(1)))
                    .isPresent();
            return answered(plan(request, "waf-rule-block-v1", evidenceId(request)), DOCUMENT);
        };

        assertThatThrownBy(worker::poll).hasMessage("lease is lost");

        assertThat(stateOf(incident)).isEqualTo("TRIAGED");
        assertThat(evidenceOf(incident)).containsExactly("ev-waf-" + incident);
        assertThat(callsOf(incident)).isEmpty();
        assertThat(jobsOf(incident)).containsExactly("RUNNING");
    }

    @Test
    void shutdownIsNotRecordedAsAFailure() {
        UUID incident = triaged(passed("942100"));
        Thread caller = Thread.currentThread();
        agent = request -> {
            caller.interrupt();
            return new Reply(503, "{\"reason\": \"MODEL_TIMEOUT\"}");
        };

        try {
            worker.poll();
        } finally {
            assertThat(Thread.interrupted()).isTrue();
        }

        assertThat(callsOf(incident)).isEmpty();
        assertThat(jobsOf(incident)).containsExactly("RUNNING");
    }

    @Test
    void incidentWithoutEvidenceIsNotAsked() {
        UUID incident = triaged(null);
        attach(incident, DOCUMENT);

        worker.poll();

        assertThat(asked).isEmpty();
        assertThat(stateOf(incident)).isEqualTo("MANUAL_REQUIRED");
        assertThat(reasonOf(incident)).isEqualTo("붙은 근거가 없어 분석하지 않음");
    }

    // ---- 도구

    private static void answer(HttpExchange exchange) throws IOException {
        try (exchange) {
            JsonNode request = JSON.readTree(exchange.getRequestBody().readAllBytes());
            asked.add(request);
            Reply reply = agent.apply(request);
            byte[] body = reply.body().getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Location", "/analyze");
            exchange.sendResponseHeaders(reply.status(), body.length);
            exchange.getResponseBody().write(body);
        }
    }

    private static Reply answered(String output, String... knowledgeIds) {
        return new Reply(
                200,
                JSON.writeValueAsString(Map.of(
                        "output",
                        output,
                        "knowledgeIds",
                        knowledgeIds,
                        "knowledgeSnapshot",
                        "knowledge-1",
                        "model",
                        "served-model",
                        "promptVersion",
                        "prompt-1",
                        "finishReason",
                        "stop",
                        "promptTokens",
                        30,
                        "completionTokens",
                        4,
                        "seconds",
                        1.5)));
    }

    private static String plan(JsonNode request, String template, String evidenceId) {
        return """
                {"incidentId": "%s", "incidentType": "WAF_MISS", "riskLevel": "HIGH",
                 "templateId": "%s", "impactScope": ["%s"],
                 "findings": [{"field": "wafDecision", "value": "matched", "evidenceIds": ["%s"]}]}""".formatted(request.path("incidentId").asString(), template, APP, evidenceId);
    }

    private static String evidenceId(JsonNode request) {
        return request.path("evidence").path(0).path("id").asString();
    }

    private static List<String> strings(JsonNode array) {
        return array.valueStream().map(JsonNode::asString).toList();
    }

    private static List<?> errors(String contract, String json) throws IOException {
        return SchemaRegistry.withDialect(Dialects.getDraft202012())
                .getSchema(Files.readString(CONTRACTS.resolve(contract + ".schema.json")), InputFormat.JSON)
                .validate(json, InputFormat.JSON);
    }

    private static String example(String name) {
        try {
            return Files.readString(CONTRACTS.resolve("examples").resolve(name));
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    private static String passed(String ruleId) {
        return """
                {"method": "GET", "path": "/", "action": "ALLOW", "stoppedBy": null, "matchedRules": ["%s"]}""".formatted(ruleId);
    }

    private void namespace() {
        jdbc.sql("""
                        INSERT INTO asset (id, kind, name, environment)
                        VALUES (?, 'K8S_NAMESPACE', 'shop', 'LOCAL') ON CONFLICT DO NOTHING
                        """).param(NAMESPACE).update();
    }

    /** @param log 근거로 붙일 WAF 로그. null이면 붙이지 않는다 */
    private UUID triaged(String log) {
        UUID id = jdbc.sql("""
                        INSERT INTO incident (dedup_key, title, source_asset_id, target_asset_id)
                        VALUES (gen_random_uuid()::text, 'test', ?, ?) RETURNING id
                        """).params(APP, WAF).query(UUID.class).single();
        if (log != null) {
            jdbc.sql("""
                            INSERT INTO evidence (id, source, source_ref, content, content_sha256, collected_at)
                            VALUES (?, 'WAF_LOG', 'test', ?, repeat('0', 64), now())
                            """).params("ev-waf-" + id, log).update();
            attach(id, "ev-waf-" + id);
        }
        transitions.transition(id, IncidentState.DETECTED, IncidentState.TRIAGED, "system:test", "test");
        return id;
    }

    private void attach(UUID incident, String evidence) {
        jdbc.sql("INSERT INTO incident_evidence (incident_id, evidence_id) VALUES (?, ?)")
                .params(incident, evidence)
                .update();
    }

    /** 세 번째 시도 도중 죽은 워커가 남긴 작업. 등록은 poll이 하는 것과 같다. */
    private void diedOnTheLastAttempt(UUID incident) {
        Function<JsonNode, Reply> usual = agent;
        List<UUID> others = jdbc.sql("SELECT id FROM incident WHERE state = 'TRIAGED' AND id <> ?")
                .param(incident)
                .query(UUID.class)
                .list();
        others.forEach(other -> setState(other, "DETECTED"));
        agent = request -> new Reply(503, "{\"reason\": \"MODEL_TIMEOUT\"}");
        worker.poll();
        agent = usual;
        asked.clear();
        others.forEach(other -> setState(other, "TRIAGED"));
        jdbc.sql("ALTER TABLE model_call DISABLE TRIGGER model_call_append_only")
                .update();
        jdbc.sql("DELETE FROM model_call WHERE incident_id = ?").param(incident).update();
        jdbc.sql("ALTER TABLE model_call ENABLE TRIGGER model_call_append_only").update();
        jdbc.sql("UPDATE job SET attempt = max_attempts WHERE incident_id = ?")
                .param(incident)
                .update();
        expireLeases();
    }

    private void expireLeases() {
        jdbc.sql("UPDATE job SET lease_expires_at = now() - interval '1 second' WHERE state = 'RUNNING'")
                .update();
    }

    private void assertAnalyzedByRules(UUID incident, String why) {
        assertThat(stateOf(incident)).isEqualTo("PROPOSED");
        assertThat(analyzerOf(planOf(incident))).isEqualTo("RULES");
        assertThat(reasonOf(incident)).isEqualTo("analysis result " + planOf(incident) + ". " + why);
    }

    private void setState(UUID incident, String state) {
        jdbc.sql("UPDATE incident SET state = ? WHERE id = ?")
                .params(state, incident)
                .update();
    }

    private String stateOf(UUID incident) {
        return jdbc.sql("SELECT state FROM incident WHERE id = ?")
                .param(incident)
                .query(String.class)
                .single();
    }

    private UUID planOf(UUID incident) {
        return jdbc.sql("SELECT analysis_result_id FROM incident WHERE id = ?")
                .param(incident)
                .query((rs, row) -> rs.getObject(1, UUID.class))
                .list()
                .getFirst();
    }

    private String analyzerOf(UUID plan) {
        return jdbc.sql("SELECT analyzer FROM analysis_result WHERE id = ?")
                .param(plan)
                .query(String.class)
                .single();
    }

    private String reasonOf(UUID incident) {
        return jdbc.sql("""
                        SELECT reason FROM audit_log WHERE subject_type = 'incident' AND subject_id = ?
                        ORDER BY id DESC LIMIT 1
                        """).param(incident.toString()).query(String.class).single();
    }

    private List<String> evidenceOf(UUID incident) {
        return jdbc.sql("SELECT evidence_id FROM incident_evidence WHERE incident_id = ? ORDER BY evidence_id")
                .param(incident)
                .query(String.class)
                .list();
    }

    private List<String> jobsOf(UUID incident) {
        return jdbc.sql("SELECT concat_ws(' ', state, last_error) FROM job WHERE incident_id = ? AND kind = 'ANALYZE'"
                        + " ORDER BY created_at")
                .param(incident)
                .query(String.class)
                .list();
    }

    private List<Call> callsOf(UUID incident) {
        return jdbc.sql("SELECT attempt, outcome, reason, analysis_result_id FROM model_call WHERE incident_id = ?"
                        + " ORDER BY recorded_at, attempt")
                .param(incident)
                .query((rs, row) -> new Call(
                        rs.getInt("attempt"),
                        rs.getString("outcome"),
                        rs.getString("reason"),
                        rs.getObject("analysis_result_id", UUID.class)))
                .list();
    }
}
