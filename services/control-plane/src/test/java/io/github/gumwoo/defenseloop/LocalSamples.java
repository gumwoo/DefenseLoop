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
import org.springframework.web.client.RestClient;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * just control-plane-run으로 띄운 콘솔에서 볼 사건. 탐지와 분석 에이전트가 아직 없어서 손으로 넣는다.
 *
 * <p>사건과 근거는 SQL로 넣고, WAF 로그와 분석 결과는 실제 입구({@link WafLogIngest}, {@link AnalysisIntake})로 넣는다. 그래서 검증, 바꿀 규칙 계산, 전이는 실제 규칙을 따른다. 시작하고 1분 뒤 사건 하나가
 * 분석 결과를 받아, 콘솔이 전이를 실시간으로 받는 것을 볼 수 있다.
 *
 * <p>{@link TestControlPlaneApplication}만 이 설정을 넣는다. 테스트의 Spring 컨텍스트에는 들어가지 않는다.
 */
@TestConfiguration(proxyBeanMethods = false)
@Profile("local")
class LocalSamples {

    private static final Logger log = LoggerFactory.getLogger(LocalSamples.class);

    /** 감사 로그에 남는 이름. 사람이 한 일처럼 보이지 않게 한다. */
    private static final String ACTOR = "system:local-samples";

    private static final String WEB_APP = "asset-juice-shop";
    private static final String WAF = "asset-coraza-crs";
    private static final Duration LATE_ARRIVAL = Duration.ofMinutes(1);
    private static final Path MEASURED = Path.of("../../experiments/probe-coraza-policy-reload/results/requests.jsonl");

    /**
     * @param analysis 분석 결과 원문. null이면 분석 전에 머문다. %s는 사건 ID로 바뀐다
     * @param requests 사건의 요청마다 걸린 규칙을 빈칸으로 이은 것. 요청 세트 v0를 보내 잰 기록에 있는 조합이다(experiments/probe-coraza-policy-reload).
     *     비어 있으면 WAF 로그를 붙이지 않는다
     */
    record Sample(String key, String title, IncidentState state, String analysis, String... requests) {}

    private static String plan(String risk, String uncertainty, String template, String findings) {
        return """
                {"incidentId": "%%s", "riskLevel": "%s", "uncertainty": "%s", "templateId": "%s",
                 "impactScope": ["%s"], "findings": [%s]}""".formatted(risk, uncertainty, template, WAF, findings);
    }

    private static final String SQLI_FINDINGS = """
            {"field": "matchedRule", "value": "942100 SQL Injection Attack Detected via libinjection",
             "evidenceIds": ["ev-waf-sqli-search"]},
            {"field": "requestCount", "value": "5분 동안 38회, 같은 출발지", "evidenceIds": ["ev-waf-sqli-search"]}""";

    private static final List<Sample> SAMPLES = List.of(
            new Sample(
                    "sample:sqli-search",
                    "검색 API에 SQL 인젝션 시도 반복 (/rest/products/search)",
                    IncidentState.TRIAGED,
                    plan("HIGH", "LOW", "waf-rule-block-v1", SQLI_FINDINGS),
                    "942100 942190 942270 942360",
                    "942100"),
            new Sample(
                    "sample:admin-path",
                    "관리자 화면 경로를 여러 출발지에서 탐색 (/administration)",
                    IncidentState.TRIAGED,
                    plan("MEDIUM", "MEDIUM", "waf-rule-block-v1", """
                            {"field": "matchedRule", "value": "913100 Found User-Agent associated with security scanner",
                             "evidenceIds": ["ev-waf-admin-path"]}"""),
                    "913100"),
            new Sample(
                    "sample:sqli-login",
                    "로그인 API에 SQL 인젝션 시도 (/rest/user/login)",
                    IncidentState.TRIAGED,
                    plan("HIGH", "LOW", "waf-rule-block-v1", """
                            {"field": "matchedRule", "value": "942100 SQL Injection Attack Detected via libinjection",
                             "evidenceIds": ["ev-waf-sqli-login"]}"""),
                    "942100"),
            new Sample(
                    "sample:login-burst",
                    "로그인 API 실패 요청 급증 (/rest/user/login)",
                    IncidentState.TRIAGED,
                    plan("MEDIUM", "HIGH", "MANUAL_REQUIRED", """
                            {"field": "requestCount", "value": "10분 동안 1,204회, 출발지 57곳",
                             "evidenceIds": ["ev-waf-login-burst"]}""")),
            new Sample(
                    "sample:coupon",
                    "쿠폰 적용 API 파라미터 변조 (/rest/basket/6/coupon)",
                    IncidentState.TRIAGED,
                    plan("LOW", "LOW", "waf-rate-limit-v1", """
                            {"field": "matchedRule", "value": "920230 Multiple URL Encoding Detected",
                             "evidenceIds": ["ev-waf-coupon"]}""")),
            new Sample(
                    "sample:upload-xxe",
                    "파일 업로드 경로에 XML 외부 엔티티 의심 요청 (/file-upload)",
                    IncidentState.TRIAGED,
                    "{\"incidentId\": \"%s\", \"riskLevel\": \"HIGH\", \"findings\": [{\"field\": \"matchedRule\","),
            new Sample("sample:ftp-traversal", "FTP 디렉터리에서 경로 탐색 시도 (/ftp/../../etc)", IncidentState.DETECTED, null));

    private static final Sample LATE = new Sample(
            "sample:review-nosql",
            "리뷰 수정 API에 NoSQL 연산자 주입 (/rest/products/reviews)",
            IncidentState.TRIAGED,
            plan("HIGH", "LOW", "waf-rule-block-v1", """
                    {"field": "matchedRule", "value": "942290 Finds basic MongoDB SQL injection attempts",
                     "evidenceIds": ["ev-waf-review-nosql"]}"""),
            "911100 942290");

    /** kind에 연결하지 않았을 때 쓰는 메모리 안의 WAF. 정책을 바꾸는 코드는 실제와 같고, 바꾼 정책은 바로 켜진 것으로 친다. 재검증 요청에는 실제로 잰 규칙이 걸린다. */
    @Bean
    @Profile("!kind")
    InMemoryWaf inMemoryWaf() {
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
    @Profile("!kind")
    WafAdapter inMemoryAdapter(InMemoryWaf waf) {
        return waf.adapter();
    }

    @Bean
    @Profile("!kind")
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
    ApplicationRunner insertLocalSamples(
            JdbcClient jdbc,
            WafLogIngest wafLog,
            AnalysisIntake intake,
            IncidentTransitions transitions,
            Environment environment) {
        return args -> {
            boolean realWaf = environment.matchesProfiles("kind");
            asset(jdbc, WEB_APP, "WEB_APP", "Juice Shop (실습 웹앱)");
            asset(jdbc, WAF, "WAF_WEB_ACL", realWaf ? "Coraza CRS 규칙 세트" : "Coraza CRS 규칙 세트(메모리 흉내)");
            for (Sample sample : SAMPLES) {
                UUID id = incident(jdbc, wafLog, transitions, sample);
                if (sample.analysis() != null) {
                    intake.receive(id, sample.analysis().formatted(id));
                }
            }
            UUID late = incident(jdbc, wafLog, transitions, LATE);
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
                    intake.receive(late, LATE.analysis().formatted(late));
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            });
        };
    }

    private static void asset(JdbcClient jdbc, String id, String kind, String name) {
        jdbc.sql("INSERT INTO asset (id, kind, name, environment) VALUES (?, ?, ?, 'LOCAL')")
                .params(id, kind, name)
                .update();
    }

    private static UUID incident(JdbcClient jdbc, WafLogIngest wafLog, IncidentTransitions transitions, Sample sample)
            throws IOException {
        UUID id = jdbc.sql("""
                        INSERT INTO incident (dedup_key, title, source_asset_id, target_asset_id)
                        VALUES (?, ?, ?, ?) RETURNING id
                        """)
                .params(sample.key(), sample.title(), WEB_APP, WAF)
                .query(UUID.class)
                .single();
        String evidence = "ev-waf-" + sample.key().substring("sample:".length());
        // 첫 요청은 분석 결과가 인용하는 근거에 붙인다. 요청이 없는 사건도 그 근거는 있어야 한다.
        for (int i = 0; i < Math.max(1, sample.requests().length); i++) {
            String suffix = i == 0 ? "" : "-" + (i + 1);
            if (i < sample.requests().length) {
                String auditLog = auditLog(sample.key() + suffix, sample.requests()[i]);
                wafLog.ingest(WafLogFormat.CORAZA_AUDIT_JSON, new BufferedReader(new StringReader(auditLog)));
            }
            jdbc.sql("""
                            WITH added AS (
                                INSERT INTO evidence
                                    (id, source, source_ref, content, content_sha256, collected_at, waf_event_id)
                                VALUES (?, 'WAF_LOG', 'local-sample', ?, encode(sha256(convert_to(?, 'UTF8')), 'hex'),
                                        now(), (SELECT id FROM waf_event WHERE source_event_id = ?))
                                RETURNING id
                            )
                            INSERT INTO incident_evidence (incident_id, evidence_id) SELECT ?, id FROM added
                            """)
                    .params(evidence + suffix, sample.title(), sample.title(), sample.key() + suffix, id)
                    .update();
        }
        if (sample.state() == IncidentState.TRIAGED) {
            transitions.transition(id, IncidentState.DETECTED, IncidentState.TRIAGED, ACTOR, "로컬 시연 데이터: 분석 대상으로 분류");
        }
        return id;
    }

    /** 모든 규칙이 관측인 Coraza를 통과한 요청의 감사 로그. 수집기가 읽는 필드만 있다. */
    private static String auditLog(String id, String rules) {
        String messages = Stream.of(rules.split(" "))
                .map("{\"error_message\": \"[client \\\"192.0.2.1\\\"] Coraza: Warning. [id \\\"%s\\\"]\"}"::formatted)
                .collect(Collectors.joining(", "));
        return """
                {"transaction": {"id": "%s", "unix_timestamp": %d, "is_interrupted": false}, "messages": [%s]}""".formatted(id, System.currentTimeMillis() * 1_000_000, messages);
    }
}
