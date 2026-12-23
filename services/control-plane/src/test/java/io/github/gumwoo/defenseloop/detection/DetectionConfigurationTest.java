package io.github.gumwoo.defenseloop.detection;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import io.github.gumwoo.defenseloop.evidence.IncidentEvidence;
import io.github.gumwoo.defenseloop.incident.DetectedIncidents;
import io.github.gumwoo.defenseloop.incident.IncidentTransitions;
import io.github.gumwoo.defenseloop.waflog.IncidentRequests;
import io.github.gumwoo.defenseloop.waflog.WafLogSource;
import java.util.List;
import java.util.Properties;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.config.YamlPropertiesFactoryBean;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.core.io.ClassPathResource;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.transaction.support.TransactionTemplate;

class DetectionConfigurationTest {

    private static final String[] ASSETS = {
        "defenseloop.detection.waf-asset-id=asset-coraza-crs", "defenseloop.detection.app-asset-id=asset-juice-shop"
    };

    private final ApplicationContextRunner context = new ApplicationContextRunner()
            .withUserConfiguration(DetectionConfiguration.class)
            .withBean(IncidentRequests.class, () -> mock())
            .withBean(IncidentEvidence.class, () -> mock())
            .withBean(DetectedIncidents.class, () -> mock())
            .withBean(IncidentTransitions.class, () -> mock())
            .withBean(JdbcClient.class, () -> mock())
            .withBean(TransactionTemplate.class, () -> mock());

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
        fails("defenseloop.detection.waf-asset-id=", "waf-asset-id is required");
        fails("defenseloop.detection.app-asset-id=", "app-asset-id is required");
        fails("defenseloop.detection.interval=0s", "interval must be positive");
        fails("defenseloop.detection.gathering=-1s", "gathering must not be negative");
        fails("defenseloop.detection.max-evidence=0", "max-evidence must be positive");
        fails("defenseloop.detection.max-open-paths=0", "max-open-paths must be positive");
    }

    private void fails(String property, String message) {
        enabled.withBean(WafLogSource.class, () -> logsOf("asset-coraza-crs"))
                .withPropertyValues(property)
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
