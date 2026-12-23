package io.github.gumwoo.defenseloop;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.tuple;
import static org.awaitility.Awaitility.await;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import io.github.gumwoo.defenseloop.LocalSamples.InMemoryWaf;
import io.github.gumwoo.defenseloop.execution.WafAdapter;
import io.github.gumwoo.defenseloop.incident.IncidentState;
import io.github.gumwoo.defenseloop.incident.IncidentTransitions;
import io.github.gumwoo.defenseloop.waflog.CorazaLog;
import io.github.gumwoo.defenseloop.waflog.WafLogIngest;
import io.github.gumwoo.defenseloop.waflog.WafLogSource;
import java.io.IOException;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpRequest.BodyPublishers;
import java.net.http.HttpResponse.BodyHandlers;
import java.time.Duration;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.ApplicationRunner;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

/**
 * WAF가 요청을 받은 때부터 공격이 막힐 때까지. 사람은 승인만 한다. 앱에서 돌아가는 그대로 정해진 간격으로 돌고, WAF만 메모리 안의 것이다({@link LocalSamples}).
 */
@Import({TestcontainersConfiguration.class, RuleAnalysisFlowTest.Lab.class})
@SpringBootTest(
        properties = {
            "CONSOLE_OPERATOR_PASSWORD_HASH=" + ConsoleLogin.PASSWORD_HASH,
            "CONSOLE_AUDITOR_PASSWORD_HASH=" + ConsoleLogin.PASSWORD_HASH,
            "defenseloop.detection.enabled=true",
            "defenseloop.detection.interval=100ms",
            "defenseloop.detection.gathering=0s",
            "defenseloop.analysis.rules.enabled=true",
            "defenseloop.analysis.rules.interval=100ms",
            "defenseloop.response.poll-interval=100ms",
            "defenseloop.response.confirm-interval=100ms"
        })
@AutoConfigureMockMvc
@ActiveProfiles("local")
class RuleAnalysisFlowTest {

    private static final Duration LONG_ENOUGH = Duration.ofSeconds(60);

    @TestConfiguration(proxyBeanMethods = false)
    static class Lab {

        @Bean
        ApplicationRunner assets(JdbcClient jdbc) {
            return args -> {
                LocalSamples.asset(jdbc, LocalSamples.WAF, "WAF_WEB_ACL", "waf", "LOCAL");
                LocalSamples.asset(jdbc, LocalSamples.WEB_APP, "WEB_APP", "app", "LOCAL");
            };
        }

        @Bean
        InMemoryWaf waf() {
            return LocalSamples.inMemoryWaf();
        }

        @Bean
        WafAdapter adapter(InMemoryWaf waf) {
            return waf.adapter();
        }

        @Bean
        WafLogSource logs(InMemoryWaf waf, WafLogIngest ingest) {
            return waf.traffic().logs(LocalSamples.WAF, ingest);
        }
    }

    private record Ended(String state, String reason, int normalRequests, List<String> plannedRules) {}

    @Autowired
    InMemoryWaf waf;

    @Autowired
    IncidentTransitions transitions;

    @Autowired
    MockMvc mvc;

    @Autowired
    JdbcClient jdbc;

    /** 요청마다 걸리는 규칙은 요청 세트 v0를 모든 규칙이 관측인 Coraza에 보내 잰 것이다(experiments/probe-coraza-policy-reload). */
    @Test
    void attackIsBlockedAfterNothingButAnApproval() throws Exception {
        List<CorazaLog.Measured> requests = CorazaLog.measured("observe");
        for (CorazaLog.Measured request : requests) {
            assertThat(send(request)).isEqualTo(200);
        }

        long caught = requests.stream().filter(it -> it.rules().length > 0).count();
        await().atMost(LONG_ENOUGH)
                .until(() -> jdbc.sql("SELECT count(incident_id) FROM waf_event")
                                .query(Long.class)
                                .single()
                        == caught);
        await().atMost(LONG_ENOUGH)
                .until(() ->
                        count("dedup_key <> 'no-evidence' AND state NOT IN ('VALIDATED', 'MANUAL_REQUIRED')") == 0);

        List<Ended> ended = ended();
        assertThat(ended).hasSize(36);
        List<Ended> waiting =
                ended.stream().filter(it -> it.state().equals("VALIDATED")).toList();
        assertThat(waiting)
                .hasSize(31)
                .allSatisfy(it -> assertThat(it.normalRequests())
                        .as("정상 요청이 든 사건은 승인을 기다리지 않는다")
                        .isZero());
        assertThat(waiting.stream().flatMap(it -> it.plannedRules().stream()).distinct())
                .hasSize(24);
        assertThat(ended)
                .filteredOn(it -> it.state().equals("MANUAL_REQUIRED"))
                .extracting(Ended::reason, Ended::normalRequests)
                .containsExactlyInAnyOrder(
                        tuple("공격을 찾는 규칙에 걸리지 않아 공격인지 가릴 수 없음", 58),
                        tuple("걸린 규칙이 모두 정상 요청에도 걸려 차단하지 않음", 1),
                        tuple("걸린 규칙이 모두 정상 요청에도 걸려 차단하지 않음", 1),
                        tuple("걸린 규칙이 모두 정상 요청에도 걸려 차단하지 않음", 1),
                        tuple("걸린 규칙이 모두 정상 요청에도 걸려 차단하지 않음", 0));
        assertThat(jdbc.sql("SELECT DISTINCT analyzer FROM analysis_result")
                        .query(String.class)
                        .list())
                .containsExactly("RULES");

        UUID plan = jdbc.sql("""
                        SELECT i.analysis_result_id FROM incident i
                        JOIN policy_change c ON c.analysis_result_id = i.analysis_result_id
                        WHERE i.state = 'VALIDATED' AND c.rule_ids = '{942290}'
                        """).query(UUID.class).single();
        approve(plan);
        await().atMost(LONG_ENOUGH)
                .until(() -> count("state = 'RESOLVED' AND analysis_result_id = '" + plan + "'") == 1);

        List<CorazaLog.Measured> stopped = requests.stream()
                .filter(request -> List.of(request.rules()).contains("942290"))
                .toList();
        assertThat(stopped).isNotEmpty();
        for (CorazaLog.Measured request : stopped) {
            assertThat(send(request)).isEqualTo(403);
        }
        // 막힌 공격도 새 사건이 된다. 할 대응이 없어 사람에게 간다.
        await().atMost(LONG_ENOUGH).until(() -> count("state = 'MANUAL_REQUIRED' AND dedup_key <> 'no-evidence'") > 5);
        assertThat(ended())
                .filteredOn(it -> it.state().equals("MANUAL_REQUIRED"))
                .extracting(Ended::reason)
                .contains("WAF가 이미 막은 요청임. 공격을 막은 것인지 정상 요청을 막은 것인지 로그로 가릴 수 없음");
    }

    @Test
    void incidentWithoutEvidenceIsHandedToAPerson() {
        UUID id = jdbc.sql("""
                        INSERT INTO incident (dedup_key, title, target_asset_id) VALUES ('no-evidence', 'test', ?)
                        RETURNING id
                        """).params(LocalSamples.WAF).query(UUID.class).single();
        transitions.transition(id, IncidentState.DETECTED, IncidentState.TRIAGED, "system:test", "test");

        await().atMost(LONG_ENOUGH).until(() -> count("dedup_key = 'no-evidence' AND state = 'MANUAL_REQUIRED'") == 1);
    }

    private int send(CorazaLog.Measured request) throws IOException, InterruptedException {
        try (HttpClient client = HttpClient.newHttpClient()) {
            return client.send(
                            HttpRequest.newBuilder(waf.traffic().url().resolve(request.uri()))
                                    .method(request.method(), BodyPublishers.noBody())
                                    .header("X-DefenseLoop-Test-Id", UUID.randomUUID() + "-" + request.testId())
                                    .build(),
                            BodyHandlers.discarding())
                    .statusCode();
        }
    }

    private void approve(UUID plan) throws Exception {
        mvc.perform(post("/api/response-plans/" + plan + "/approve")
                        .header("Host", "127.0.0.2")
                        .with(user("operator").roles("SECURITY_OPERATOR"))
                        .with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"reason\": \"test\"}"))
                .andExpect(status().isNoContent());
    }

    private int count(String condition) {
        return jdbc.sql("SELECT count(*) FROM incident WHERE " + condition)
                .query(Integer.class)
                .single();
    }

    /** WAF 로그로 만든 사건. 정상 요청 수는 요청 세트의 시험 ID로 센다. */
    private List<Ended> ended() {
        return jdbc.sql("""
                        SELECT i.state,
                               (SELECT a.reason FROM audit_log a
                                WHERE a.subject_type = 'incident' AND a.subject_id = i.id::text
                                ORDER BY a.id DESC LIMIT 1) AS reason,
                               (SELECT count(*) FROM waf_event e
                                WHERE e.incident_id = i.id AND e.test_id NOT LIKE '%-attack-%') AS normal_requests,
                               COALESCE(c.rule_ids, '{}') AS rule_ids
                        FROM waf_incident w
                        JOIN incident i ON i.id = w.incident_id
                        LEFT JOIN policy_change c ON c.analysis_result_id = i.analysis_result_id
                        ORDER BY i.state, reason
                        """)
                .query((rs, row) -> new Ended(
                        rs.getString("state"), rs.getString("reason"), rs.getInt("normal_requests"), List.of((String[])
                                rs.getArray("rule_ids").getArray())))
                .list();
    }
}
