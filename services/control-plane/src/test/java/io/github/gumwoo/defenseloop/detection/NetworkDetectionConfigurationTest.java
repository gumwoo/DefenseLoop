package io.github.gumwoo.defenseloop.detection;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

import io.github.gumwoo.defenseloop.connectivity.ConnectivityRuns;
import java.time.Duration;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

class NetworkDetectionConfigurationTest {

    private static final String DETECTION = "defenseloop.detection.enabled=true";
    private static final String SHOP = "defenseloop.connectivity.asset-id=asset-shop";

    private final ApplicationContextRunner context =
            DetectionContext.with(NetworkDetectionConfiguration.class).withBean(ConnectivityRuns.class, () -> mock());

    @Test
    void needsBothDetectionAndANamespace() {
        context.withPropertyValues(DETECTION).run(app -> assertThat(app).doesNotHaveBean(NetworkWatch.class));
        context.withPropertyValues(SHOP).run(app -> assertThat(app).doesNotHaveBean(NetworkWatch.class));
        context.withPropertyValues(SHOP, "defenseloop.detection.enabled=false")
                .run(app -> assertThat(app).doesNotHaveBean(NetworkWatch.class));
        context.withPropertyValues(DETECTION, SHOP)
                .run(app -> assertThat(app.getBean(NetworkWatch.class))
                        .hasFieldOrPropertyWithValue("interval", Duration.ofMinutes(1))
                        .hasFieldOrPropertyWithValue("confirmAfter", Duration.ofSeconds(5)));
    }

    @Test
    void wrongSettingsStopTheStart() {
        fails("defenseloop.detection.network.interval=0s", "interval must be positive");
        fails("defenseloop.detection.network.confirm-after=-1s", "confirm-after must not be negative");
    }

    private void fails(String property, String message) {
        context.withPropertyValues(DETECTION, SHOP, property)
                .run(app -> assertThat(app).getFailure().rootCause().hasMessageContaining(message));
    }
}
