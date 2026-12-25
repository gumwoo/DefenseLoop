package io.github.gumwoo.defenseloop.connectivity;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.jdbc.core.simple.JdbcClient;

class ConnectivityConfigurationTest {

    private static final String[] PROBES = {
        "defenseloop.connectivity.probes.web=http://web.shop.svc:9090",
        "defenseloop.connectivity.probes.orders=http://orders.shop.svc:9090",
        "defenseloop.connectivity.probes.ledger=http://ledger.shop.svc:9090"
    };

    private final ApplicationContextRunner context = new ApplicationContextRunner()
            .withUserConfiguration(ConnectivityConfiguration.class)
            .withBean(JdbcClient.class, () -> mock());

    private final ApplicationContextRunner shop =
            context.withPropertyValues("defenseloop.connectivity.asset-id=asset-shop");

    @Test
    void readsTheShippedMatrixOnlyWhenANamespaceIsGiven() {
        context.withPropertyValues(PROBES).run(app -> assertThat(app).doesNotHaveBean(ConnectivityRuns.class));
        shop.withPropertyValues(PROBES)
                .run(app -> assertThat(app.getBean(ConnectivityRuns.class))
                        .returns("asset-shop", ConnectivityRuns::assetId)
                        .extracting("matrix")
                        .isEqualTo(NetworkMatrixTest.shipped()));
    }

    /** 프로브 주소를 하나 빠뜨리면 그 통신은 영영 시험되지 않는다. */
    @Test
    void wrongSettingsStopTheStart() {
        fails(shop.withPropertyValues(PROBES[0], PROBES[1]), "must have exactly [ledger, orders, web]");
        fails(
                shop.withPropertyValues(PROBES)
                        .withPropertyValues("defenseloop.connectivity.probes.other=http://other:9090"),
                "must have exactly [ledger, orders, web]");
        fails(
                shop.withPropertyValues(PROBES).withPropertyValues("defenseloop.connectivity.probes.web=file:///etc"),
                "probes.web must be an http(s) URL");
        fails(
                shop.withPropertyValues(PROBES).withPropertyValues("defenseloop.connectivity.probes.web=web:9090"),
                "probes.web must be an http(s) URL");
        fails(
                context.withPropertyValues(PROBES).withPropertyValues("defenseloop.connectivity.asset-id="),
                "asset-id is required");
        fails(
                shop.withPropertyValues(PROBES)
                        .withPropertyValues("defenseloop.connectivity.matrix=classpath:policies/no-such-file.yaml"),
                "no-such-file.yaml");
    }

    private static void fails(ApplicationContextRunner context, String message) {
        context.run(app -> assertThat(app).getFailure().rootCause().hasMessageContaining(message));
    }
}
