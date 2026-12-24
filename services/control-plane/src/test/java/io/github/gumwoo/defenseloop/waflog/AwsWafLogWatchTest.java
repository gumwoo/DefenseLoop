package io.github.gumwoo.defenseloop.waflog;

import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;

import com.sun.net.httpserver.HttpServer;
import io.github.gumwoo.defenseloop.LoopbackServer;
import io.github.gumwoo.defenseloop.TestcontainersConfiguration;
import io.github.gumwoo.defenseloop.aws.AwsJsonApi;
import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.InstantSource;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.ApplicationRunner;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.core.io.ClassPathResource;
import org.springframework.jdbc.core.simple.JdbcClient;
import software.amazon.awssdk.auth.credentials.AwsBasicCredentials;
import software.amazon.awssdk.auth.credentials.StaticCredentialsProvider;
import tools.jackson.databind.json.JsonMapper;

/** CloudWatch Logs에 있는 AWS WAF의 로그가 저절로 사건이 되는지. 앱에서 돌아가는 그대로 타이머로 읽는다. */
@Import({TestcontainersConfiguration.class, AwsWafLogWatchTest.Lab.class})
@SpringBootTest(
        properties = {
            "defenseloop.detection.enabled=true",
            "defenseloop.detection.waf-asset-id=asset-aws-waf",
            "defenseloop.detection.app-asset-id=asset-juice-shop",
            // 세 페이지를 쉬지 않고 이어 읽어야 30초 안에 사건이 모두 생긴다. 페이지마다 쉬면 40초가 걸린다.
            "defenseloop.detection.interval=20s"
        })
class AwsWafLogWatchTest {

    @TestConfiguration(proxyBeanMethods = false)
    static class Lab {

        /** 한 페이지에 로그 하나씩 준다. nextToken은 다음에 줄 로그의 번호다. */
        @Bean(destroyMethod = "")
        HttpServer cloudWatchLogs() throws IOException {
            JsonMapper json = JsonMapper.builder().build();
            List<String> log = new ClassPathResource("waflog/aws-waf.log")
                    .getContentAsString(StandardCharsets.UTF_8)
                    .lines()
                    .toList();
            return LoopbackServer.start(exchange -> {
                int at = json.readTree(exchange.getRequestBody().readAllBytes())
                        .path("nextToken")
                        .asInt(0);
                var events = List.of(Map.of("message", log.get(at)));
                byte[] page = json.writeValueAsBytes(
                        at + 1 < log.size()
                                ? Map.of("events", events, "nextToken", Integer.toString(at + 1))
                                : Map.of("events", events));
                exchange.sendResponseHeaders(200, page.length);
                exchange.getResponseBody().write(page);
                exchange.close();
            });
        }

        /** 시간 제한이 0이라 한 번에 한 페이지만 읽는다. 끝까지 가려면 여러 번 이어 읽어야 한다. */
        @Bean
        WafLogSource logs(HttpServer cloudWatchLogs, WafLogIngest ingest) {
            AwsJsonApi api = new AwsJsonApi(
                    URI.create("http://localhost:" + cloudWatchLogs.getAddress().getPort() + "/"),
                    "logs",
                    "Logs_20140328",
                    "ap-northeast-2",
                    StaticCredentialsProvider.create(AwsBasicCredentials.create("AKIDEXAMPLE", "secret-value")));
            return new AwsWafLogs(
                    "asset-aws-waf", api, "aws-waf-logs-lab", Duration.ZERO, InstantSource.system(), ingest);
        }

        @Bean
        ApplicationRunner assets(JdbcClient jdbc) {
            return args -> jdbc.sql("""
                            INSERT INTO asset (id, kind, name, environment)
                            VALUES ('asset-aws-waf', 'WAF_WEB_ACL', 'waf', 'AWS'), ('asset-juice-shop', 'WEB_APP', 'app', 'AWS')
                            """).update();
        }
    }

    @Autowired
    JdbcClient jdbc;

    @Autowired
    WafLogSource logs;

    @Test
    void attacksInTheLogBecomeIncidents() {
        await().atMost(Duration.ofSeconds(30))
                .untilAsserted(
                        () -> assertThat(jdbc.sql("SELECT title FROM incident WHERE target_asset_id = 'asset-aws-waf'")
                                        .query(String.class)
                                        .list())
                                .containsExactlyInAnyOrder(
                                        "WAF가 막은 요청: GET /rest/products/search 규칙 lab-rate-limit",
                                        "WAF를 통과한 요청: GET /rest/products/search 규칙 SQLi_QUERYARGUMENTS, lab-sqli-count",
                                        "WAF가 막은 요청: POST /rest/user/login 규칙 CrossSiteScripting_BODY, SizeRestrictions_BODY"));
    }

    /** AWS는 로그가 보통 최대 10분 늦는다고 한다(docs/design/waf-log-ingest.md). */
    @Test
    void readsAgainAsFarBackAsAwsLogsCanBeLate() {
        assertThat(logs.maxDelay()).isGreaterThan(Duration.ofMinutes(10));
    }
}
