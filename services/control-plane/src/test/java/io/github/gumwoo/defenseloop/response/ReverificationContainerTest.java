package io.github.gumwoo.defenseloop.response;

import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;

import io.github.gumwoo.defenseloop.TestcontainersConfiguration;
import io.github.gumwoo.defenseloop.execution.ConfigMapApi;
import io.github.gumwoo.defenseloop.execution.CorazaAdapter;
import io.github.gumwoo.defenseloop.execution.CorazaContainer;
import io.github.gumwoo.defenseloop.execution.WafAdapter;
import io.github.gumwoo.defenseloop.incident.PlanApproved;
import io.github.gumwoo.defenseloop.waflog.WafLogFormat;
import io.github.gumwoo.defenseloop.waflog.WafLogIngest;
import io.github.gumwoo.defenseloop.waflog.WafLogSource;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.StringReader;
import java.io.UncheckedIOException;
import java.net.URI;
import java.time.Duration;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.web.client.RestClient;
import org.testcontainers.containers.GenericContainer;

/**
 * 승인된 대응을 실제 Coraza에 적용하고, 실제 요청 세트로 재검증한다. 워커는 평소처럼 스스로 돈다. Docker가 떠 있어야 한다.
 *
 * <p>Kubernetes만 흉내다(정책 파일 복사, 로그는 컨테이너 출력). 뒤에 앱이 없어 통과한 요청은 502를 받지만, 판정은 WAF 로그로 하므로 상관없다.
 */
@Import({TestcontainersConfiguration.class, ReverificationContainerTest.Waf.class})
@SpringBootTest(
        properties = {
            "defenseloop.response.confirm-interval=1s",
            // 942100은 정상 요청 1건에도 걸리는데 이 목록에는 없다.
            "defenseloop.response.normal-request-rules.asset-real-coraza=classpath:normal-request-rules-incomplete.json",
            // 재검증하는 동안에도 같은 로그로 사건을 만든다.
            "defenseloop.detection.enabled=true",
            "defenseloop.detection.interval=500ms",
            "defenseloop.detection.gathering=0s",
            "defenseloop.detection.coraza.waf-asset-id=asset-real-coraza",
            "defenseloop.detection.coraza.app-asset-id=asset-behind-coraza"
        })
class ReverificationContainerTest {

    private static final String ASSET = "asset-real-coraza";

    @TestConfiguration(proxyBeanMethods = false)
    static class Waf {

        @Bean(destroyMethod = "stop")
        GenericContainer<?> coraza() {
            GenericContainer<?> coraza = CorazaContainer.create();
            coraza.start();
            return coraza;
        }

        @Bean
        ConfigMapApi configMapApi(GenericContainer<?> coraza) {
            return new ConfigMapApi(files -> CorazaContainer.mountPolicy(coraza, files));
        }

        @Bean
        WafAdapter adapter(GenericContainer<?> coraza, ConfigMapApi api) {
            // 로컬 kind처럼 IP로 부른다. Host가 IP라서 켜지기 전의 표지 요청이 CRS 920350에 걸린다.
            URI entry = URI.create("http://127.0.0.1:" + coraza.getMappedPort(8080));
            return new CorazaAdapter(ASSET, api.client(), RestClient.create(entry), entry, "lab", "coraza-policy");
        }

        @Bean
        WafLogSource logs(GenericContainer<?> coraza, WafLogIngest ingest) {
            return new WafLogSource() {
                @Override
                public String assetId() {
                    return ASSET;
                }

                @Override
                public void collect(Duration period) {
                    try {
                        ingest.ingest(
                                WafLogFormat.CORAZA_AUDIT_JSON, new BufferedReader(new StringReader(coraza.getLogs())));
                    } catch (IOException e) {
                        throw new UncheckedIOException(e);
                    }
                }
            };
        }
    }

    @Autowired
    WafAdapter waf;

    @Autowired
    JdbcClient jdbc;

    @Autowired
    ApplicationEventPublisher events;

    @Test
    void realWafAndTheWholeSet() {
        jdbc.sql("INSERT INTO asset (id, kind, name, environment) VALUES (?, 'WAF_WEB_ACL', 'waf', 'LOCAL')")
                .param(ASSET)
                .update();

        // 정상 요청에는 걸리지 않는 규칙.
        UUID harmless = approve("{942190,942270,942360}");
        await().atMost(Duration.ofMinutes(1)).until(() -> stateOf(harmless), "RESOLVED"::equals);
        assertThat(lastReason(harmless)).isEqualTo("재검증 통과: 정상 요청 194건 모두 통과, 공격 요청 48건 가운데 차단 0 → 6건");

        // 정상 요청에도 걸리는 규칙을 목록이 놓쳤다.
        String kept = waf.read().sha256();
        UUID harmful = approve("{942100}");
        await().atMost(Duration.ofMinutes(1)).until(() -> stateOf(harmful), "ROLLED_BACK"::equals);
        assertThat(reasons(harmful)).contains("재검증 실패: 통과하던 정상 요청 1건이 막힘");
        assertThat(waf.read().sha256()).isEqualTo(kept);

        onlyRequestsFromOutsideBecomeIncidents();
    }

    /** 재검증 요청과 표지 요청으로는 사건이 생기지 않고, 이미 쓴 시험 ID를 베껴 보낸 공격으로는 생긴다. */
    private void onlyRequestsFromOutsideBecomeIncidents() {
        String madeByDetection = "SELECT title || ' / ' || state FROM incident JOIN waf_incident ON incident_id = id";
        await().atMost(Duration.ofSeconds(30))
                .until(() -> count("SELECT count(*) FROM waf_event WHERE grouped_at IS NULL") == 0);
        assertThat(jdbc.sql(madeByDetection).query(String.class).list()).isEmpty();
        assertThat(count("SELECT count(*) FROM waf_event WHERE test_id IN (SELECT test_id FROM replay_request)"
                        + " AND matched_rules <> '[]'"))
                .isPositive();
        assertThat(count("SELECT count(*) FROM waf_event WHERE terminating_rule_id = '10000'"))
                .isPositive();

        String usedId = jdbc.sql("SELECT test_id FROM replay_request LIMIT 1")
                .query(String.class)
                .single();
        RestClient.create(waf.entryUrl())
                .get()
                .uri("/rest/products/search?q={q}", "')) UNION SELECT 1,2,3--")
                .header(RequestSet.TEST_ID_HEADER, usedId)
                .exchange((request, response) -> response.getStatusCode());
        await().atMost(Duration.ofSeconds(30))
                .untilAsserted(() -> assertThat(
                                jdbc.sql(madeByDetection).query(String.class).list())
                        .singleElement()
                        .asString()
                        .contains("GET /rest/products/search", "942100")
                        .endsWith("/ TRIAGED"));
    }

    private int count(String query) {
        return jdbc.sql(query).query(Integer.class).single();
    }

    /** 지금 정책을 기준으로 정해 승인까지 받은 대응. */
    private UUID approve(String ruleIds) {
        UUID incident = jdbc.sql("INSERT INTO incident (dedup_key, title, state, target_asset_id)"
                        + " VALUES (?, 'test', 'APPROVED', ?) RETURNING id")
                .params(UUID.randomUUID().toString(), ASSET)
                .query(UUID.class)
                .single();
        UUID plan = jdbc.sql(
                        "INSERT INTO analysis_result (incident_id, raw, target_asset_id) VALUES (?, '{}', ?) RETURNING id")
                .params(incident, ASSET)
                .query(UUID.class)
                .single();
        jdbc.sql("UPDATE incident SET analysis_result_id = ? WHERE id = ?")
                .params(plan, incident)
                .update();
        jdbc.sql("INSERT INTO policy_change (analysis_result_id, asset_id, rule_action, rule_ids, base_sha256)"
                        + " VALUES (?, ?, 'BLOCK', CAST(? AS text[]), ?)")
                .params(plan, ASSET, ruleIds, waf.read().sha256())
                .update();
        events.publishEvent(new PlanApproved(incident, plan));
        return incident;
    }

    private String stateOf(UUID incident) {
        return jdbc.sql("SELECT state FROM incident WHERE id = ?")
                .param(incident)
                .query(String.class)
                .single();
    }

    private List<String> reasons(UUID incident) {
        return jdbc.sql("SELECT reason FROM audit_log WHERE subject_id = ? ORDER BY id")
                .param(incident.toString())
                .query(String.class)
                .list();
    }

    private String lastReason(UUID incident) {
        return reasons(incident).getLast();
    }
}
