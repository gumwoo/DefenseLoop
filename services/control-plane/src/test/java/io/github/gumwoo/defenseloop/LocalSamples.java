package io.github.gumwoo.defenseloop;

import io.github.gumwoo.defenseloop.analysis.AnalysisIntake;
import io.github.gumwoo.defenseloop.execution.WafAdapter;
import io.github.gumwoo.defenseloop.incident.IncidentState;
import io.github.gumwoo.defenseloop.incident.IncidentTransitions;
import java.time.Duration;
import java.util.List;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.ApplicationRunner;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Profile;
import org.springframework.jdbc.core.simple.JdbcClient;

/**
 * just control-plane-run으로 띄운 콘솔에서 볼 사건. 탐지와 분석 에이전트가 아직 없어서 손으로 넣는다.
 *
 * <p>사건과 근거는 SQL로 넣고, 분석 결과는 실제 입구({@link AnalysisIntake})로 넣는다. 그래서 검증과 전이는 실제 규칙을 따른다. 시작하고 1분 뒤 사건 하나가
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

    /** @param analysis 분석 결과 원문. null이면 분석 전에 머문다. %s는 사건 ID로 바뀐다 */
    record Sample(String key, String title, IncidentState state, String analysis) {}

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
                    plan("HIGH", "LOW", "waf-block-path-v1", SQLI_FINDINGS)),
            new Sample(
                    "sample:admin-path",
                    "관리자 화면 경로를 여러 출발지에서 탐색 (/administration)",
                    IncidentState.TRIAGED,
                    plan("MEDIUM", "MEDIUM", "waf-block-path-v1", """
                            {"field": "matchedRule", "value": "913100 Found User-Agent associated with security scanner",
                             "evidenceIds": ["ev-waf-admin-path"]}""")),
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
            "sample:track-order",
            "주문 추적 API에 NoSQL 연산자 주입 (/rest/track-order)",
            IncidentState.TRIAGED,
            plan("HIGH", "LOW", "waf-block-path-v1", """
                    {"field": "matchedRule", "value": "942290 Finds basic MongoDB SQL injection attempts",
                     "evidenceIds": ["ev-waf-track-order"]}"""));

    /** 승인하면 WAF 정책이 실제로 바뀌는 사건. WAF가 연결됐을 때만(kind 프로필) 넣는다. 바꿀 규칙을 계산하는 코드가 아직 없어서 손으로 정한다. */
    private static final Sample APPLICABLE = new Sample(
            "sample:sqli-union",
            "검색 API에 UNION 기반 SQL 인젝션 (/rest/products/search)",
            IncidentState.TRIAGED,
            plan("HIGH", "LOW", "waf-rule-block-v1", """
                    {"field": "matchedRule", "value": "942270 Looking for basic sql injection",
                     "evidenceIds": ["ev-waf-sqli-union"]}"""));

    private static final String APPLICABLE_RULE = "942270";

    @Bean
    ApplicationRunner insertLocalSamples(
            JdbcClient jdbc, AnalysisIntake intake, IncidentTransitions transitions, ObjectProvider<WafAdapter> wafs) {
        return args -> {
            asset(jdbc, WEB_APP, "WEB_APP", "Juice Shop (실습 웹앱)");
            asset(jdbc, WAF, "WAF_WEB_ACL", "Coraza CRS 규칙 세트");
            for (Sample sample : SAMPLES) {
                UUID id = incident(jdbc, transitions, sample);
                if (sample.analysis() != null) {
                    intake.receive(id, sample.analysis().formatted(id));
                }
            }
            wafs.ifAvailable(waf -> {
                UUID id = incident(jdbc, transitions, APPLICABLE);
                intake.receive(id, APPLICABLE.analysis().formatted(id));
                jdbc.sql("""
                                INSERT INTO policy_change (analysis_result_id, asset_id, rule_action, rule_ids, base_sha256)
                                SELECT analysis_result_id, target_asset_id, 'BLOCK', ARRAY[?], ? FROM incident WHERE id = ?
                                """).params(APPLICABLE_RULE, waf.read().sha256(), id).update();
                log.info("승인하면 WAF 정책이 바뀌는 사건을 넣었다: {}", APPLICABLE.title());
            });
            UUID late = incident(jdbc, transitions, LATE);
            int count = jdbc.sql("SELECT count(*) FROM incident")
                    .query(Integer.class)
                    .single();
            log.info("로컬 사건 {}개를 넣었다. {} 뒤 사건 하나가 분석 결과를 받는다.", count, LATE_ARRIVAL);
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

    private static UUID incident(JdbcClient jdbc, IncidentTransitions transitions, Sample sample) {
        String evidence = "ev-waf-" + sample.key().substring("sample:".length());
        jdbc.sql("""
                        INSERT INTO evidence (id, source, source_ref, content, content_sha256, collected_at)
                        VALUES (?, 'WAF_LOG', 'local-sample', ?, encode(sha256(convert_to(?, 'UTF8')), 'hex'), now())
                        """).params(evidence, sample.title(), sample.title()).update();
        UUID id = jdbc.sql("""
                        INSERT INTO incident (dedup_key, title, source_asset_id, target_asset_id)
                        VALUES (?, ?, ?, ?) RETURNING id
                        """)
                .params(sample.key(), sample.title(), WEB_APP, WAF)
                .query(UUID.class)
                .single();
        jdbc.sql("INSERT INTO incident_evidence (incident_id, evidence_id) VALUES (?, ?)")
                .params(id, evidence)
                .update();
        if (sample.state() == IncidentState.TRIAGED) {
            transitions.transition(id, IncidentState.DETECTED, IncidentState.TRIAGED, ACTOR, "로컬 시연 데이터: 분석 대상으로 분류");
        }
        return id;
    }
}
