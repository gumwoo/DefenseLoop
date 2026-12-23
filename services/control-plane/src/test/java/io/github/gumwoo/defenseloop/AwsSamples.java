package io.github.gumwoo.defenseloop;

import io.github.gumwoo.defenseloop.LocalSamples.LoggedRequest;
import io.github.gumwoo.defenseloop.analysis.AnalysisIntake;
import io.github.gumwoo.defenseloop.incident.IncidentTransitions;
import io.github.gumwoo.defenseloop.waflog.WafLogFormat;
import io.github.gumwoo.defenseloop.waflog.WafLogIngest;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationRunner;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Profile;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.transaction.support.TransactionTemplate;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * just control-plane-run-aws로 띄운 콘솔에서 볼 사건. {@link LocalSamples}와 같은 방법으로 넣는다.
 *
 * <p>사건의 WAF 로그는 그 회차에 요청 세트를 보내 받은 것이다(just aws-measure). 어느 AWS 규칙이 걸리는지 미리 적어 두지 않는다. 걸린 규칙이 없거나, 모두 정상 요청에도 걸리거나 요청의 형태만 보는 것이면 사건은
 * 사람에게 넘어간다. 그래도 승인할 사건이 남도록 공격 종류를 여럿 둔다.
 */
@TestConfiguration(proxyBeanMethods = false)
@Profile("aws")
class AwsSamples {

    private static final Logger log = LoggerFactory.getLogger(AwsSamples.class);

    private static final String WAF = "asset-aws-waf"; // application-aws.yaml과 같다
    private static final Path LOGS = Path.of("../../experiments/probe-aws-waf-request-set/results/raw-logs.jsonl");
    private static final JsonMapper JSON = JsonMapper.builder().build();

    /** @param requests 요청 세트의 시험 ID */
    record Sample(String key, String title, String... requests) {}

    private static final List<Sample> SAMPLES = List.of(
            new Sample(
                    "sample:sqli-search",
                    "검색 API에 SQL 인젝션 시도 반복 (/rest/products/search)",
                    "attack-0001",
                    "attack-0007"),
            new Sample(
                    "sample:xss-review",
                    "리뷰 작성 API에 스크립트 삽입 시도 (/rest/products/reviews)",
                    "attack-0016",
                    "attack-0020"),
            new Sample("sample:sqli-login", "로그인 API에 SQL 인젝션 시도 (/rest/user/login)", "attack-0002", "attack-0008"),
            new Sample(
                    "sample:command-review",
                    "리뷰 작성 API에 명령 주입 시도 (/rest/products/reviews)",
                    "attack-0028",
                    "attack-0034"),
            new Sample("sample:jndi-search", "검색 API에 JNDI 조회 문자열 (/rest/products/search)", "attack-0046"));

    @Bean
    ApplicationRunner insertAwsSamples(
            JdbcClient jdbc,
            WafLogIngest wafLog,
            AnalysisIntake intake,
            IncidentTransitions transitions,
            TransactionTemplate transaction) {
        return args -> {
            List<String> logs = Files.readAllLines(LOGS);
            LocalSamples.asset(jdbc, LocalSamples.WEB_APP, "WEB_APP", "Juice Shop (미니 스택)", "AWS");
            LocalSamples.asset(jdbc, WAF, "WAF_WEB_ACL", "AWS WAF Web ACL (미니 스택)", "AWS");
            for (Sample sample : SAMPLES) {
                List<LoggedRequest> requests = new ArrayList<>();
                for (String testId : sample.requests()) {
                    requests.add(logged(logs, testId));
                }
                UUID id = LocalSamples.incident(jdbc, wafLog, sample.key(), sample.title(), WAF, requests);
                String analysis = LocalSamples.plan("HIGH", "LOW", "waf-rule-block-v1", """
                        {"field": "requestCount", "value": "%d", "evidenceIds": ["%s"]}""".formatted(
                                requests.size(), LocalSamples.evidenceId(sample.key(), 0)));
                LocalSamples.analyzed(transaction, transitions, intake, id, analysis.formatted(id, WAF));
            }
            log.info("사건 {}개를 넣었다. 승인하면 미니 스택의 Web ACL이 실제로 바뀐다.", SAMPLES.size());
        };
    }

    /** 보낼 때 시험 ID 앞에 붙인 실행 ID까지 로그에서 읽는다. */
    private static LoggedRequest logged(List<String> logs, String testId) {
        for (String line : logs) {
            for (JsonNode header : JSON.readTree(line).path("httpRequest").path("headers")) {
                String value = header.path("value").asString("");
                if (header.path("name").asString("").equalsIgnoreCase("X-DefenseLoop-Test-Id")
                        && value.endsWith("-" + testId)) {
                    return new LoggedRequest(WafLogFormat.AWS_WAF, value, line);
                }
            }
        }
        throw new IllegalStateException(LOGS + "에 " + testId + "의 로그가 없다. just aws-measure를 먼저 돌린다.");
    }
}
