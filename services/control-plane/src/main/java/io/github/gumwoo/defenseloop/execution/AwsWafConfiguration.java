package io.github.gumwoo.defenseloop.execution;

import io.github.gumwoo.defenseloop.aws.AwsJsonApi;
import java.net.URI;
import java.util.List;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.util.Assert;
import org.springframework.util.StringUtils;

/** AWS WAF 어댑터. 설정이 없으면 만들지 않는다. */
@Configuration(proxyBeanMethods = false)
@ConditionalOnProperty("defenseloop.execution.aws-waf.asset-id")
@EnableConfigurationProperties(AwsWafConfiguration.Properties.class)
class AwsWafConfiguration {

    /**
     * @param assetId Web ACL의 자산 ID(asset.id)
     * @param profile 실행기 역할(waf-executor)을 쓰는 AWS 프로필. 없으면 SDK가 정한 순서로 찾는다
     * @param wafUrl Web ACL이 붙은 ALB 주소. 표지 요청과 재검증 요청을 여기로 보낸다
     * @param probeUrls 표지 요청만 따로 보낼 주소. 포트 포워딩으로 붙을 때 ALB의 주소마다 하나씩 적는다. 없으면 wafUrl의 이름이 가리키는 주소를 모두 찾는다
     */
    @ConfigurationProperties("defenseloop.execution.aws-waf")
    record Properties(
            String assetId,
            String region,
            String profile,
            String webAclName,
            String webAclId,
            URI wafUrl,
            List<URI> probeUrls) {

        Properties {
            Assert.hasText(assetId, "defenseloop.execution.aws-waf.asset-id is required");
            Assert.hasText(region, "defenseloop.execution.aws-waf.region is required");
            Assert.hasText(webAclName, "defenseloop.execution.aws-waf.web-acl-name is required");
            Assert.hasText(webAclId, "defenseloop.execution.aws-waf.web-acl-id is required");
            Assert.notNull(wafUrl, "defenseloop.execution.aws-waf.waf-url is required");
            profile = StringUtils.hasText(profile) ? profile : null; // 빈 환경 변수를 넘기면 빈 문자열이 온다.
            probeUrls = probeUrls == null ? List.of() : List.copyOf(probeUrls);
        }
    }

    @Bean
    AwsWafAdapter awsWafAdapter(Properties properties) {
        return new AwsWafAdapter(
                properties.assetId(),
                AwsJsonApi.wafv2(properties.region(), properties.profile()),
                properties.webAclName(),
                properties.webAclId(),
                properties.wafUrl(),
                properties.probeUrls());
    }
}
