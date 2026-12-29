package io.github.gumwoo.defenseloop.detection;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import io.github.gumwoo.defenseloop.detection.LookupProperties.Endpoint;
import io.github.gumwoo.defenseloop.detection.LookupProperties.Limit;
import io.github.gumwoo.defenseloop.waflog.IncidentRequests;
import io.github.gumwoo.defenseloop.waflog.LookupRequests;
import io.github.gumwoo.defenseloop.waflog.WafLogSource;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.Properties;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.config.YamlPropertiesFactoryBean;
import org.springframework.boot.test.context.ConfigDataApplicationContextInitializer;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.core.io.ClassPathResource;

class DetectionConfigurationTest {

    private static final String[] ASSETS = {
        "defenseloop.detection.waf-asset-id=asset-coraza-crs", "defenseloop.detection.app-asset-id=asset-juice-shop"
    };

    private final ApplicationContextRunner context = DetectionContext.with(DetectionConfiguration.class)
            .withBean(IncidentRequests.class, () -> mock())
            .withBean(LookupRequests.class, () -> mock())
            .withInitializer(new ConfigDataApplicationContextInitializer());

    private final ApplicationContextRunner enabled =
            context.withPropertyValues("defenseloop.detection.enabled=true").withPropertyValues(ASSETS);

    @Test
    void nothingRunsUnlessEnabled() {
        context.withPropertyValues(ASSETS)
                .run(app -> assertThat(app).doesNotHaveBean(WafLogWatch.class).doesNotHaveBean(WafIncidents.class));
        enabled.withPropertyValues("defenseloop.detection.enabled=false")
                .run(app -> assertThat(app).doesNotHaveBean(WafLogWatch.class));
    }

    @Test
    void localProfileNamesTheAssets() {
        Properties local = yaml("application-local.yaml");
        List.of(ASSETS).forEach(asset -> {
            String[] pair = asset.split("=");
            assertThat(local.getProperty(pair[0])).isEqualTo(pair[1]);
        });
    }

    /** local과 함께 켠다. 로그를 읽는 곳과 정책을 바꾸는 곳이 같은 WAF여야 한다. */
    @Test
    void awsProfileWatchesTheAwsWaf() {
        Properties aws = yaml("application-aws.yaml");
        assertThat(aws.getProperty("defenseloop.detection.waf-asset-id"))
                .isEqualTo(aws.getProperty("defenseloop.waflog.aws-waf.asset-id"))
                .isEqualTo(aws.getProperty("defenseloop.execution.aws-waf.asset-id"));
        assertThat(aws).doesNotContainKey("defenseloop.detection.enabled");
    }

    /** 자산을 적은 local 프로필도 켜지는 않는다. */
    @Test
    void shippedFilesLeaveItOff() {
        assertThat(yaml("application.yaml")).containsEntry("defenseloop.detection.enabled", false);
        assertThat(yaml("application-local.yaml")).doesNotContainKey("defenseloop.detection.enabled");
    }

    @Test
    void readsTheLogsOfTheConfiguredWaf() {
        enabled.withBean("aws", WafLogSource.class, () -> logsOf("asset-aws-waf"))
                .withBean("coraza", WafLogSource.class, () -> logsOf("asset-coraza-crs"))
                .run(app -> assertThat(app).hasSingleBean(WafLogWatch.class));
        enabled.withBean(WafLogSource.class, () -> logsOf("asset-aws-waf"))
                .run(app ->
                        assertThat(app).getFailure().rootCause().hasMessage("no WAF log source for asset-coraza-crs"));
    }

    /** 재검증이 쓰는 것을 그대로 쓰면 서로 읽던 자리를 잃는다. */
    @Test
    void doesNotShareTheReaderWithReverification() {
        WafLogSource shared = logsOf("asset-coraza-crs");
        WafLogSource own = logsOf("asset-coraza-crs");
        when(shared.newReader()).thenReturn(own);
        enabled.withBean(WafLogSource.class, () -> shared)
                .run(app -> assertThat(app.getBean(WafLogWatch.class))
                        .extracting("logs")
                        .isSameAs(own));
    }

    @Test
    void wrongSettingsStopTheStart() {
        fails("waf-asset-id is required", "defenseloop.detection.waf-asset-id=");
        fails("app-asset-id is required", "defenseloop.detection.app-asset-id=");
        fails("interval must be positive", "defenseloop.detection.interval=0s");
        fails("gathering must not be negative", "defenseloop.detection.gathering=-1s");
        fails("max-evidence must be positive", "defenseloop.detection.max-evidence=0");
        fails("max-open-paths must be positive", "defenseloop.detection.max-open-paths=0");
    }

    /** 기준값의 근거는 docs/design/lookup-incident.md와 account-access-incident.md에 있다. 값을 바꾸면 그 문서도 고친다. */
    @Test
    void shippedLookupLimits() {
        enabled.withBean(WafLogSource.class, () -> logsOf("asset-coraza-crs")).run(app -> {
            LookupProperties lookups = app.getBean(LookupProperties.class);
            assertThat(lookups.limits())
                    .containsExactly(new Limit(Duration.ofMinutes(30), 10), new Limit(Duration.ofHours(24), 50));
            assertThat(lookups.endpoints())
                    .containsExactly(
                            new Endpoint(
                                    "security-question",
                                    "GET",
                                    "/rest/user/security-question",
                                    "email",
                                    false,
                                    List.of()),
                            new Endpoint(
                                    "address-list",
                                    "GET",
                                    "/api/Addresss",
                                    null,
                                    true,
                                    List.of(
                                            new Limit(Duration.ofMinutes(10), 10),
                                            new Limit(Duration.ofHours(24), 50))));
            assertThat(lookups.endpoints())
                    .extracting(lookups::limits)
                    .containsExactly(
                            lookups.limits(), lookups.endpoints().getLast().limits());
        });
    }

    /** 조용히 아무것도 세지 않는 채로 뜨지 않는다. 목록 하나를 바꾸면 그 목록 전체를 바꾸는 것이다. */
    @Test
    void wrongLookupSettingsStopTheStart() {
        String lookup = "defenseloop.detection.lookup.";
        String window = lookup + "limits[0].window=";
        String values = lookup + "limits[0].values=";
        fails("window must be at least 1m", window + "59s", values + "1");
        fails("window must be at least 1m", values + "1");
        fails("values must be positive", window + "1m", values + "0");
        fails("limits is required", lookup + "limits=");
        fails("endpoints is required", lookup + "endpoints=");
        String[] endpoint = {
            lookup + "endpoints[0].id=a",
            lookup + "endpoints[0].method=GET",
            lookup + "endpoints[0].path=/a",
            lookup + "endpoints[0].query=q"
        };
        fails("id is required", with(endpoint, 0, "id="));
        fails("method must be upper case: a", with(endpoint, 1, "method=get"));
        fails("method must be GET, which also counts HEAD: a", with(endpoint, 1, "method=HEAD"));
        fails("path must start with / and have no query or variable: a", with(endpoint, 2, "path=/a?q"));
        fails("path must start with / and have no query or variable: a", with(endpoint, 2, "path=/a/{id}"));
        fails("query must be a parameter name without brackets: a", with(endpoint, 3, "query="));
        fails("query must be a parameter name without brackets: a", with(endpoint, 3, "query=q[]"));
        fails("exactly one of query and account is required: a", Arrays.copyOf(endpoint, 3));
        fails(
                "exactly one of query and account is required: a",
                Stream.concat(Stream.of(endpoint), Stream.of(lookup + "endpoints[0].account=true"))
                        .toArray(String[]::new));
        fails(
                "window must be at least 1m",
                Stream.concat(
                                Stream.of(endpoint),
                                Stream.of(
                                        lookup + "endpoints[0].limits[0].window=59s",
                                        lookup + "endpoints[0].limits[0].values=1"))
                        .toArray(String[]::new));
        fails("limit", lookup + "limit=1");
        fails(
                "id must be unique",
                Stream.concat(Stream.of(endpoint), Stream.of(endpoint).map(it -> it.replace("[0]", "[1]")))
                        .toArray(String[]::new));
        for (String path : List.of("/A", "/a/", "//a")) {
            fails(
                    "method and path must be unique",
                    Stream.concat(
                                    Stream.of(endpoint),
                                    Stream.of(
                                            lookup + "endpoints[1].id=b",
                                            lookup + "endpoints[1].method=GET",
                                            lookup + "endpoints[1].path=" + path,
                                            lookup + "endpoints[1].query=other"))
                            .toArray(String[]::new));
        }
    }

    private static String[] with(String[] endpoint, int index, String setting) {
        String[] changed = endpoint.clone();
        changed[index] = "defenseloop.detection.lookup.endpoints[0]." + setting;
        return changed;
    }

    private void fails(String message, String... properties) {
        enabled.withBean(WafLogSource.class, () -> logsOf("asset-coraza-crs"))
                .withPropertyValues(properties)
                .run(app -> assertThat(app).getFailure().rootCause().hasMessageContaining(message));
    }

    private static WafLogSource logsOf(String assetId) {
        WafLogSource logs = mock();
        when(logs.assetId()).thenReturn(assetId);
        return logs;
    }

    private static Properties yaml(String file) {
        YamlPropertiesFactoryBean yaml = new YamlPropertiesFactoryBean();
        yaml.setResources(new ClassPathResource(file));
        return yaml.getObject();
    }
}
