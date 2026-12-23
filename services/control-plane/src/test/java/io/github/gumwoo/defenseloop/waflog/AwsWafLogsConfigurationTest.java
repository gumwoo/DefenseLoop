package io.github.gumwoo.defenseloop.waflog;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

class AwsWafLogsConfigurationTest {

    private static final String PREFIX = "defenseloop.waflog.aws-waf.";

    private final ApplicationContextRunner context = new ApplicationContextRunner()
            .withUserConfiguration(AwsWafLogsConfiguration.class)
            .withBean(WafLogIngest.class, () -> mock(WafLogIngest.class));

    @Test
    void createsTheSourceOnlyWhenConfigured() {
        context.run(without -> assertThat(without).hasNotFailed().doesNotHaveBean(WafLogSource.class));

        context.withPropertyValues(
                        PREFIX + "asset-id=asset-aws",
                        PREFIX + "region=ap-northeast-2",
                        PREFIX + "log-group=aws-waf-logs-lab")
                .run(with ->
                        assertThat(with.getBean(WafLogSource.class).assetId()).isEqualTo("asset-aws"));
    }

    /** 빈 이름의 프로필을 찾다가 첫 호출에서 실패하지 않게 한다. */
    @Test
    void emptyProfileMeansNoProfile() {
        assertThat(new AwsWafLogsConfiguration.Properties("asset-aws", "ap-northeast-2", "", "aws-waf-logs-lab")
                        .profile())
                .isNull();
    }

    @Test
    void failsToStartWithoutTheLogGroup() {
        context.withPropertyValues(PREFIX + "asset-id=asset-aws", PREFIX + "region=ap-northeast-2")
                .run(started ->
                        assertThat(started).getFailure().hasStackTraceContaining(PREFIX + "log-group is required"));
    }
}
