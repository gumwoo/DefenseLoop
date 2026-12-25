package io.github.gumwoo.defenseloop.connectivity;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.util.Map;
import java.util.Set;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.io.Resource;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.util.Assert;

/** 통신을 시험할 네임스페이스 하나. defenseloop.connectivity.asset-id를 적었을 때만 켠다. */
@Configuration(proxyBeanMethods = false)
@ConditionalOnProperty("defenseloop.connectivity.asset-id")
@EnableConfigurationProperties(ConnectivityConfiguration.Properties.class)
class ConnectivityConfiguration {

    /**
     * @param assetId 시험할 네임스페이스(asset.id)
     * @param matrix 허용하는 통신과 막아야 하는 통신
     * @param probes 매트릭스에 나오는 서비스마다 프로브의 제어 포트 주소. 경로는 붙이지 않는다
     */
    @ConfigurationProperties("defenseloop.connectivity")
    record Properties(
            String assetId,

            @DefaultValue("classpath:policies/network-matrix.yaml")
            Resource matrix,

            @DefaultValue Map<String, URI> probes) {

        Properties {
            Assert.hasText(assetId, "defenseloop.connectivity.asset-id is required");
            probes.forEach((service, url) -> Assert.isTrue(
                    url.getHost() != null && Set.of("http", "https").contains(url.getScheme()),
                    () -> "defenseloop.connectivity.probes." + service + " must be an http(s) URL"));
        }
    }

    @Bean
    ConnectivityRuns connectivityRuns(Properties properties, JdbcClient jdbc) throws IOException {
        NetworkMatrix matrix;
        try (InputStream in = properties.matrix().getInputStream()) {
            matrix = NetworkMatrix.read(in);
        }
        Assert.state(
                properties.probes().keySet().equals(matrix.services()),
                () -> "defenseloop.connectivity.probes must have exactly " + matrix.services());
        return new ConnectivityRuns(properties.assetId(), matrix, new ProbeClient(properties.probes()), jdbc);
    }
}
