package io.github.gumwoo.defenseloop.waflog;

import io.github.gumwoo.defenseloop.aws.AwsJsonApi;
import java.net.URI;
import java.time.Duration;
import java.time.InstantSource;
import java.util.regex.Pattern;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.util.Assert;
import org.springframework.util.StringUtils;
import software.amazon.awssdk.auth.credentials.AwsBasicCredentials;
import software.amazon.awssdk.auth.credentials.StaticCredentialsProvider;

/** AWS WAF의 로그를 읽는 곳. defenseloop.waflog.aws-waf 설정이 있을 때만 만든다. */
@Configuration(proxyBeanMethods = false)
@ConditionalOnProperty("defenseloop.waflog.aws-waf.asset-id")
@EnableConfigurationProperties({AwsWafLogsConfiguration.Properties.class, AccountTokens.class})
class AwsWafLogsConfiguration {

    private static final Logger log = LoggerFactory.getLogger(AwsWafLogsConfiguration.class);

    /** 읽는 동안 다른 사건의 작업이 기다린다. 다 읽지 못하면 다음에 이어 읽는다. */
    private static final Duration TIME_LIMIT = Duration.ofSeconds(30);

    /**
     * @param assetId 로그를 남긴 Web ACL의 자산 ID(asset.id)
     * @param profile 로그를 읽는 역할(waf-log-reader)을 쓰는 AWS 프로필. 정책을 바꾸는 실행기의 역할과 다르다. 없으면 SDK가 정한 순서로 찾는다
     * @param logGroup 로그 그룹 이름. AWS가 aws-waf-logs-로 시작하는 이름만 받는다
     * @param testEndpoint 로그 폭주 시험의 가짜 서버(experiments/run-log-flood-local). 있으면 AWS 대신 여기서 읽는다. URI로 받으면 빈 값이 없는 값이 되어,
     *     시험하는 줄 알고 진짜 AWS를 읽게 된다
     */
    @ConfigurationProperties("defenseloop.waflog.aws-waf")
    record Properties(String assetId, String region, String profile, String logGroup, String testEndpoint) {

        /** 가짜 서버는 이 이름만 받는다. 운영 설정에 시험 주소만 섞이면 여기서 걸린다. */
        private static final String TEST_LOG_GROUP = "aws-waf-logs-flood";

        /** 실행기 설정과 asset 표에 넣지 않기로 한 자산이다. 등록되지 않은 자산의 사건은 대상이 비어 있어 정책을 바꾸는 상태(APPLYING)로 가지 못한다. */
        private static final String TEST_ASSET = "asset-flood-waf";

        private static final Pattern TEST_ENDPOINT = Pattern.compile("http://127\\.0\\.0\\.1:[1-9][0-9]{0,4}/");

        Properties {
            Assert.hasText(assetId, "defenseloop.waflog.aws-waf.asset-id is required");
            Assert.hasText(region, "defenseloop.waflog.aws-waf.region is required");
            Assert.hasText(logGroup, "defenseloop.waflog.aws-waf.log-group is required");
            profile = StringUtils.hasText(profile) ? profile : null; // 빈 환경 변수를 넘기면 빈 문자열이 온다.
            if (testEndpoint != null) {
                Assert.isTrue(
                        TEST_ENDPOINT.matcher(testEndpoint).matches(),
                        "defenseloop.waflog.aws-waf.test-endpoint must be http://127.0.0.1:<port>/");
                Assert.isTrue(
                        logGroup.equals(TEST_LOG_GROUP),
                        "defenseloop.waflog.aws-waf.test-endpoint needs log-group " + TEST_LOG_GROUP);
                Assert.isTrue(
                        assetId.equals(TEST_ASSET),
                        "defenseloop.waflog.aws-waf.test-endpoint needs asset-id " + TEST_ASSET);
                Assert.isNull(profile, "defenseloop.waflog.aws-waf.test-endpoint must not be used with profile");
            }
        }
    }

    @Bean
    WafLogSource awsWafLogs(Properties properties, WafLogIngest ingest) {
        return new AwsWafLogs(
                properties.assetId(),
                api(properties),
                properties.logGroup(),
                TIME_LIMIT,
                InstantSource.system(),
                ingest);
    }

    private static AwsJsonApi api(Properties properties) {
        if (properties.testEndpoint() == null) {
            return AwsJsonApi.logs(properties.region(), properties.profile());
        }
        log.warn("AWS가 아니라 시험용 서버의 로그를 읽는다: {}", properties.testEndpoint());
        // 진짜 자격 증명을 아예 찾지 않는다. 주소 검사에 틀린 데가 있어도 진짜 키로 서명한 요청이 다른 곳에 나가지 않는다.
        return new AwsJsonApi(
                URI.create(properties.testEndpoint()),
                "logs",
                "Logs_20140328",
                properties.region(),
                StaticCredentialsProvider.create(AwsBasicCredentials.create("flood-test", "flood-test")));
    }
}
