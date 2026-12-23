package io.github.gumwoo.defenseloop.waflog;

import io.github.gumwoo.defenseloop.aws.AwsJsonApi;
import java.time.Duration;
import java.time.InstantSource;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.util.Assert;
import org.springframework.util.StringUtils;

/** AWS WAF의 로그를 읽는 곳. defenseloop.waflog.aws-waf 설정이 있을 때만 만든다. */
@Configuration(proxyBeanMethods = false)
@ConditionalOnProperty("defenseloop.waflog.aws-waf.asset-id")
@EnableConfigurationProperties(AwsWafLogsConfiguration.Properties.class)
class AwsWafLogsConfiguration {

    /** 재검증 작업의 lease(2분) 안에 마지막 페이지를 받아 저장하고 정책까지 확인할 수 있어야 한다. */
    private static final Duration TIME_LIMIT = Duration.ofSeconds(30);

    /**
     * @param assetId 로그를 남긴 Web ACL의 자산 ID(asset.id)
     * @param profile 로그를 읽는 역할(waf-log-reader)을 쓰는 AWS 프로필. 정책을 바꾸는 실행기의 역할과 다르다. 없으면 SDK가 정한 순서로 찾는다
     * @param logGroup 로그 그룹 이름. AWS가 aws-waf-logs-로 시작하는 이름만 받는다
     */
    @ConfigurationProperties("defenseloop.waflog.aws-waf")
    record Properties(String assetId, String region, String profile, String logGroup) {

        Properties {
            Assert.hasText(assetId, "defenseloop.waflog.aws-waf.asset-id is required");
            Assert.hasText(region, "defenseloop.waflog.aws-waf.region is required");
            Assert.hasText(logGroup, "defenseloop.waflog.aws-waf.log-group is required");
            profile = StringUtils.hasText(profile) ? profile : null; // 빈 환경 변수를 넘기면 빈 문자열이 온다.
        }
    }

    @Bean
    WafLogSource awsWafLogs(Properties properties, WafLogIngest ingest) {
        return new AwsWafLogs(
                properties.assetId(),
                AwsJsonApi.logs(properties.region(), properties.profile()),
                properties.logGroup(),
                TIME_LIMIT,
                InstantSource.system(),
                ingest);
    }
}
