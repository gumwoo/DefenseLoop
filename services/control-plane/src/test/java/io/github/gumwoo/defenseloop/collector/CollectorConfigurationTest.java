package io.github.gumwoo.defenseloop.collector;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.gumwoo.defenseloop.evidence.VulnerabilityEvidence;
import java.time.Duration;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mockito;
import org.springframework.beans.factory.config.YamlPropertiesFactoryBean;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.core.io.ClassPathResource;

@ExtendWith(OutputCaptureExtension.class)
class CollectorConfigurationTest {

    private final ApplicationContextRunner context = new ApplicationContextRunner()
            .withUserConfiguration(CollectorConfiguration.class)
            .withBean(VulnerabilityEvidence.class, () -> Mockito.mock(VulnerabilityEvidence.class))
            .withBean(CollectionRuns.class, () -> Mockito.mock(CollectionRuns.class));

    @Test
    void nothingIsCollectedUnlessEnabled() {
        context.run(app -> assertThat(app).doesNotHaveBean(VulnerabilityCollector.class));
        context.withPropertyValues("defenseloop.collector.enabled=false")
                .run(app -> assertThat(app).doesNotHaveBean(VulnerabilityCollector.class));
    }

    /** Gradle이 테스트에서 환경 변수로 끄므로 설정 파일의 기본값은 따로 본다. */
    @Test
    void isOffInTheShippedConfiguration() {
        YamlPropertiesFactoryBean yaml = new YamlPropertiesFactoryBean();
        yaml.setResources(new ClassPathResource("application.yaml"));

        assertThat(yaml.getObject().getProperty("defenseloop.collector.enabled"))
                .isEqualTo("false");
    }

    @Test
    void startsWithoutAnNvdKey() {
        context.withPropertyValues("defenseloop.collector.enabled=true")
                .run(app -> assertThat(app).hasSingleBean(VulnerabilityCollector.class));
    }

    /** 키가 없으면 30초에 5건까지다. */
    @Test
    void nvdPauseStaysWithinTheLimitWithoutAKey() {
        assertThat(CollectorConfiguration.NVD_PAUSE.multipliedBy(5)).isGreaterThanOrEqualTo(Duration.ofSeconds(30));
    }

    @Test
    void cveIdsAreCheckedAtStartup() {
        context.withPropertyValues(
                        "defenseloop.collector.enabled=true", "defenseloop.collector.cve-ids=CVE-2015-9235,log4shell")
                .run(app -> assertThat(app)
                        .getFailure()
                        .rootCause()
                        .hasMessage("defenseloop.collector.cve-ids: not a CVE ID: log4shell"));
    }

    @Test
    void malformedNvdKeyIsIgnoredAndNeverLogged(CapturedOutput output) {
        assertThat(CollectorConfiguration.nvdHeaders("")).isEmpty();
        assertThat(CollectorConfiguration.nvdHeaders("test-key-1")).isEqualTo(Map.of("apiKey", "test-key-1"));
        assertThat(CollectorConfiguration.nvdHeaders("test-key-2\n")).isEmpty();
        assertThat(output).contains("NVD_API_KEY의 형식이 키가 아니다").doesNotContain("test-key-2");
    }
}
