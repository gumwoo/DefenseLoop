package io.github.gumwoo.defenseloop;

import io.github.gumwoo.defenseloop.analysis.AnalysisIntake;
import io.github.gumwoo.defenseloop.execution.ConfigMapApi;
import io.github.gumwoo.defenseloop.execution.CorazaAdapter;
import io.github.gumwoo.defenseloop.execution.WafAdapter;
import io.github.gumwoo.defenseloop.incident.IncidentState;
import io.github.gumwoo.defenseloop.incident.IncidentTransitions;
import io.github.gumwoo.defenseloop.waflog.SimulatedWaf;
import io.github.gumwoo.defenseloop.waflog.WafLogFormat;
import io.github.gumwoo.defenseloop.waflog.WafLogIngest;
import io.github.gumwoo.defenseloop.waflog.WafLogSource;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.StringReader;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationRunner;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Profile;
import org.springframework.core.env.Environment;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.mock.http.client.MockClientHttpResponse;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.client.RestClient;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * just control-plane-run으로 띄운 콘솔에서 볼 사건. 분석 에이전트 없이도 볼 수 있게 분석 결과까지 손으로 넣는다.
 *
 * <p>사건과 근거는 SQL로 넣고, WAF 로그와 분석 결과는 실제 입구({@link WafLogIngest}, {@link AnalysisIntake})로 넣는다. 그래서 검증, 바꿀 규칙 계산, 전이는 실제 규칙을 따른다. 시작하고 1분 뒤 사건 하나가
 * 분석 결과를 받아, 콘솔이 전이를 실시간으로 받는 것을 볼 수 있다.
 *
 * <p>AWS WAF에 연결할 때의 사건은 {@link AwsSamples}에 있다.
 *
 * <p>{@link TestControlPlaneApplication}만 이 설정을 넣는다. 테스트의 Spring 컨텍스트에는 들어가지 않는다.
 */
@TestConfiguration(proxyBeanMethods = false)
@Profile("local")
class LocalSamples {

    private static final Logger log = LoggerFactory.getLogger(LocalSamples.class);

    /** 감사 로그에 남는 이름. 사람이 한 일처럼 보이지 않게 한다. */
    private static final String ACTOR = "system:local-samples";

    static final String WEB_APP = "asset-juice-shop";
    static final String WAF = "asset-coraza-crs";
    private static final Duration LATE_ARRIVAL = Duration.ofMinutes(1);
    private static final Path MEASURED = Path.of("../../experiments/probe-coraza-policy-reload/results/requests.jsonl");

    /**
     * @param analysis 분석 결과 원문. null이면 분석 전에 머문다. 첫 %s는 사건 ID로, 다음 %s는 WAF의 자산 ID로 바뀐다
     * @param requests 사건의 요청마다 걸린 규칙을 빈칸으로 이은 것. 요청 세트 v0를 보내 잰 기록에 있는 조합이다(experiments/probe-coraza-policy-reload).
     *     비어 있으면 WAF 로그를 붙이지 않는다
     */
    record Sample(String key, String title, String analysis, String... requests) {}

    /** WAF 로그 한 줄. 사건의 근거와는 시험 ID로 잇는다. */
    record LoggedRequest(WafLogFormat format, String testId, String line) {}

    static String plan(String risk, String uncertainty, String template, String findings) {
        return """
                {"incidentId": "%%s", "incidentType": "WAF_MISS", "riskLevel": "%s", "uncertainty": "%s", "templateId": "%s",
                 "impactScope": ["%%s"], "findings": [%s]}""".formatted(risk, uncertainty, template, findings);
    }

    private static final String SQLI_FINDINGS = """
            {"field": "matchedRule", "value": "942100 SQL Injection Attack Detected via libinjection",
             "evidenceIds": ["ev-waf-sqli-search"]},
            {"field": "requestCount", "value": "5분 동안 38회, 같은 출발지", "evidenceIds": ["ev-waf-sqli-search"]}""";

    private static final List<Sample> SAMPLES = List.of(
            new Sample(
                    "sample:sqli-search",
                    "검색 API에 SQL 인젝션 시도 반복 (/rest/products/search)",
                    plan("HIGH", "LOW", "waf-rule-block-v1", SQLI_FINDINGS),
                    "942100 942190 942270 942360",
                    "942100"),
            new Sample(
                    "sample:admin-path",
                    "관리자 화면 경로를 여러 출발지에서 탐색 (/administration)",
                    plan("MEDIUM", "MEDIUM", "waf-rule-block-v1", """
                            {"field": "matchedRule", "value": "913100 Found User-Agent associated with security scanner",
                             "evidenceIds": ["ev-waf-admin-path"]}"""),
                    "913100"),
            new Sample(
                    "sample:sqli-login",
                    "로그인 API에 SQL 인젝션 시도 (/rest/user/login)",
                    plan("HIGH", "LOW", "waf-rule-block-v1", """
                            {"field": "matchedRule", "value": "942100 SQL Injection Attack Detected via libinjection",
                             "evidenceIds": ["ev-waf-sqli-login"]}"""),
                    "942100"),
            new Sample(
                    "sample:login-burst",
                    "로그인 API 실패 요청 급증 (/rest/user/login)",
                    plan("MEDIUM", "HIGH", "MANUAL_REQUIRED", """
                            {"field": "requestCount", "value": "10분 동안 1,204회, 출발지 57곳",
                             "evidenceIds": ["ev-waf-login-burst"]}""")),
            new Sample(
                    "sample:blocked-xss",
                    "검색 API에 스크립트 삽입 시도, WAF가 막음 (/rest/products/search)",
                    plan("LOW", "LOW", "NO_ACTION", """
                                    {"field": "wafDecision", "value": "content", "evidenceIds": ["ev-waf-blocked-xss"]},
                                    {"field": "matchedRule", "value": "941100,941110,941160",
                                     "evidenceIds": ["ev-waf-blocked-xss"]}""").replace("WAF_MISS", "WEB_ATTACK_BLOCKED")),
            new Sample(
                    "sample:coupon",
                    "쿠폰 적용 API 파라미터 변조 (/rest/basket/6/coupon)",
                    plan("LOW", "LOW", "waf-rate-limit-v1", """
                            {"field": "matchedRule", "value": "920230 Multiple URL Encoding Detected",
                             "evidenceIds": ["ev-waf-coupon"]}""")),
            new Sample(
                    "sample:upload-xxe",
                    "파일 업로드 경로에 XML 외부 엔티티 의심 요청 (/file-upload)",
                    "{\"incidentId\": \"%s\", \"riskLevel\": \"HIGH\", \"findings\": [{\"field\": \"matchedRule\","),
            new Sample("sample:ftp-traversal", "FTP 디렉터리에서 경로 탐색 시도 (/ftp/../../etc)", null));

    private static final Sample LATE = new Sample(
            "sample:review-nosql",
            "리뷰 수정 API에 NoSQL 연산자 주입 (/rest/products/reviews)",
            plan("HIGH", "LOW", "waf-rule-block-v1", """
                    {"field": "matchedRule", "value": "942290 Finds basic MongoDB SQL injection attempts",
                     "evidenceIds": ["ev-waf-review-nosql"]}"""),
            "911100 942290");

    /** 실제 WAF에 연결하지 않았을 때 쓰는 메모리 안의 WAF. 정책을 바꾸는 코드는 실제와 같고, 바꾼 정책은 바로 켜진 것으로 친다. 재검증 요청에는 실제로 잰 규칙이 걸린다. */
    @Bean
    @Profile("!kind & !aws")
    static InMemoryWaf inMemoryWaf() {
        RestClient alwaysActive = RestClient.builder()
                .baseUrl("http://localhost")
                .requestInterceptor(
                        (request, body, execution) -> new MockClientHttpResponse(new byte[0], HttpStatus.I_AM_A_TEAPOT))
                .build();
        AtomicReference<WafAdapter> adapter = new AtomicReference<>();
        SimulatedWaf traffic = new SimulatedWaf(
                measuredRules()::get,
                () -> adapter.get().blockedRules(adapter.get().read()).orElseThrow());
        adapter.set(new CorazaAdapter(
                WAF, new ConfigMapApi(change -> {}).client(), alwaysActive, traffic.url(), "lab", "coraza-policy"));
        return new InMemoryWaf(adapter.get(), traffic);
    }

    record InMemoryWaf(WafAdapter adapter, SimulatedWaf traffic) {}

    @Bean
    @Profile("!kind & !aws")
    WafAdapter inMemoryAdapter(InMemoryWaf waf) {
        return waf.adapter();
    }

    @Bean
    @Profile("!kind & !aws")
    WafLogSource inMemoryLogs(InMemoryWaf waf, WafLogIngest ingest) {
        return waf.traffic().logs(WAF, ingest);
    }

    /** 요청 세트의 시험 ID마다, 모든 규칙이 관측인 실제 Coraza에서 걸린 규칙. */
    private static Map<String, List<String>> measuredRules() {
        JsonMapper json = JsonMapper.builder().build();
        try (Stream<String> lines = Files.lines(MEASURED)) {
            return lines.map(json::readTree)
                    .filter(row -> row.path("run").asString().equals("observe"))
                    .collect(Collectors.toMap(
                            row -> row.path("testId").asString(),
                            row -> row.path("rules")
                                    .valueStream()
                                    .map(JsonNode::asString)
                                    .toList()));
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    @Bean
    @Profile("!aws")
    ApplicationRunner insertLocalSamples(
            JdbcClient jdbc,
            WafLogIngest wafLog,
            AnalysisIntake intake,
            IncidentTransitions transitions,
            TransactionTemplate transaction,
            Environment environment) {
        return args -> {
            boolean realWaf = environment.matchesProfiles("kind");
            asset(jdbc, WEB_APP, "WEB_APP", "Juice Shop (실습 웹앱)", "LOCAL");
            asset(jdbc, WAF, "WAF_WEB_ACL", realWaf ? "Coraza CRS 규칙 세트" : "Coraza CRS 규칙 세트(메모리 흉내)", "LOCAL");
            for (Sample sample : SAMPLES) {
                UUID id = incident(jdbc, wafLog, sample);
                if (sample.analysis() != null) {
                    analyzed(
                            transaction,
                            transitions,
                            intake,
                            id,
                            sample.analysis().formatted(id, WAF));
                }
            }
            UUID late = incident(jdbc, wafLog, LATE);
            int count = jdbc.sql("SELECT count(*) FROM incident")
                    .query(Integer.class)
                    .single();
            log.info("로컬 사건 {}개를 넣었다. {} 뒤 사건 하나가 분석 결과를 받는다.", count, LATE_ARRIVAL);
            if (realWaf) {
                log.info("승인하면 로컬 kind의 Coraza 정책이 실제로 바뀐다.");
            }
            Thread.ofVirtual().name("local-samples").start(() -> {
                try {
                    Thread.sleep(LATE_ARRIVAL);
                    analyzed(
                            transaction,
                            transitions,
                            intake,
                            late,
                            LATE.analysis().formatted(late, WAF));
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            });
        };
    }

    static void asset(JdbcClient jdbc, String id, String kind, String name, String environment) {
        jdbc.sql("INSERT INTO asset (id, kind, name, environment) VALUES (?, ?, ?, ?)")
                .params(id, kind, name, environment)
                .update();
    }

    private static UUID incident(JdbcClient jdbc, WafLogIngest wafLog, Sample sample) throws IOException {
        List<LoggedRequest> requests = new ArrayList<>();
        for (String rules : sample.requests()) {
            String testId = evidenceId(sample.key(), requests.size());
            requests.add(new LoggedRequest(WafLogFormat.CORAZA_AUDIT_JSON, testId, auditLog(testId, rules)));
        }
        return incident(jdbc, wafLog, sample.key(), sample.title(), WAF, requests);
    }

    static UUID incident(
            JdbcClient jdbc, WafLogIngest wafLog, String key, String title, String waf, List<LoggedRequest> requests)
            throws IOException {
        UUID id =
                jdbc.sql("""
                        INSERT INTO incident (dedup_key, title, source_asset_id, target_asset_id)
                        VALUES (?, ?, ?, ?) RETURNING id
                        """).params(key, title, WEB_APP, waf).query(UUID.class).single();
        // 첫 요청은 분석 결과가 인용하는 근거에 붙인다. 요청이 없는 사건도 그 근거는 있어야 한다.
        for (int i = 0; i < Math.max(1, requests.size()); i++) {
            String testId = null;
            if (i < requests.size()) {
                LoggedRequest request = requests.get(i);
                wafLog.ingest(request.format(), new BufferedReader(new StringReader(request.line())));
                testId = request.testId();
            }
            jdbc.sql("""
                            WITH added AS (
                                INSERT INTO evidence
                                    (id, source, source_ref, content, content_sha256, collected_at, waf_event_id)
                                SELECT ?, 'WAF_LOG', 'local-sample', content,
                                       encode(sha256(convert_to(content, 'UTF8')), 'hex'), now(),
                                       (SELECT id FROM waf_event WHERE test_id = ?)
                                FROM (SELECT ?) AS log (content)
                                RETURNING id
                            )
                            INSERT INTO incident_evidence (incident_id, evidence_id) SELECT ?, id FROM added
                            """)
                    .params(evidenceId(key, i), testId, content(jdbc, testId), id)
                    .update();
        }
        return id;
    }

    /** 근거의 내용에서 검증기가 보는 값. 요청이 없는 사건이면 아무 규칙에도 걸리지 않고 통과한 로그로 적는다. */
    private static String content(JdbcClient jdbc, String testId) {
        return jdbc.sql("""
                        SELECT jsonb_build_object('action', action, 'stoppedBy', terminating_rule_id,
                                                  'matchedRules', jsonb_path_query_array(matched_rules, '$[*].ruleId'))::text
                        FROM waf_event WHERE test_id = ?
                        """).param(testId).query(String.class).optional().orElse("""
                        {"action": "ALLOW", "stoppedBy": null, "matchedRules": []}""");
    }

    /** 분석 대상으로 옮기고 분석 결과를 넣는다. 둘을 나누면 규칙 분석기(DEFENSELOOP_ANALYSIS_RULES_ENABLED)를 켰을 때 그 사이에 먼저 분석한다. */
    static void analyzed(
            TransactionTemplate transaction,
            IncidentTransitions transitions,
            AnalysisIntake intake,
            UUID id,
            String analysis) {
        transaction.executeWithoutResult(status -> {
            transitions.transition(id, IncidentState.DETECTED, IncidentState.TRIAGED, ACTOR, "로컬 시연 데이터: 분석 대상으로 분류");
            intake.receive(id, analysis);
        });
    }

    static String evidenceId(String key, int index) {
        return "ev-waf-" + key.substring("sample:".length()) + (index == 0 ? "" : "-" + (index + 1));
    }

    /** 모든 규칙이 관측인 Coraza를 통과한 요청의 감사 로그. 수집기가 읽는 필드만 있다. */
    private static String auditLog(String testId, String rules) {
        String messages = Stream.of(rules.split(" "))
                .map("{\"error_message\": \"[client \\\"192.0.2.1\\\"] Coraza: Warning. [id \\\"%s\\\"]\"}"::formatted)
                .collect(Collectors.joining(", "));
        return """
                {"transaction": {"id": "%s", "unix_timestamp": %d, "is_interrupted": false, "request": {"headers": {"x-defenseloop-test-id": ["%s"]}}}, "messages": [%s]}""".formatted(testId, System.currentTimeMillis() * 1_000_000, testId, messages);
    }
}
