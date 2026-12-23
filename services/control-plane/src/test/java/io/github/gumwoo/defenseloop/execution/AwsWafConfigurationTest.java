package io.github.gumwoo.defenseloop.execution;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.URI;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

class AwsWafConfigurationTest {

    private static final String PREFIX = "defenseloop.execution.aws-waf.";

    private final ApplicationContextRunner context =
            new ApplicationContextRunner().withUserConfiguration(AwsWafConfiguration.class);

    @Test
    void createsTheAdapterOnlyWhenConfigured() {
        context.run(without -> assertThat(without).doesNotHaveBean(WafAdapter.class));

        context.withPropertyValues(
                        PREFIX + "asset-id=asset-aws",
                        PREFIX + "region=ap-northeast-2",
                        PREFIX + "web-acl-name=lab-acl",
                        PREFIX + "web-acl-id=a1b2",
                        PREFIX + "waf-url=http://alb.test:80")
                .run(with -> {
                    WafAdapter adapter = with.getBean(WafAdapter.class);
                    assertThat(adapter.assetId()).isEqualTo("asset-aws");
                    assertThat(adapter.entryUrl()).isEqualTo(URI.create("http://alb.test:80"));
                });
    }

    /** 빈 이름의 프로필을 찾다가 첫 호출에서 실패하지 않게 한다. */
    @Test
    void emptyProfileMeansNoProfile() {
        URI waf = URI.create("http://alb.test:80");

        assertThat(new AwsWafConfiguration.Properties("asset-aws", "ap-northeast-2", "", "lab-acl", "a1b2", waf)
                        .profile())
                .isNull();
    }

    @Test
    void failsToStartWithoutTheWebAcl() {
        context.withPropertyValues(PREFIX + "asset-id=asset-aws", PREFIX + "region=ap-northeast-2")
                .run(started ->
                        assertThat(started).getFailure().hasStackTraceContaining(PREFIX + "web-acl-name is required"));
    }
}
