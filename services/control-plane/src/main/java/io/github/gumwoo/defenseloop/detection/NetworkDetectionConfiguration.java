package io.github.gumwoo.defenseloop.detection;

import io.github.gumwoo.defenseloop.connectivity.ConnectivityRuns;
import io.github.gumwoo.defenseloop.evidence.IncidentEvidence;
import io.github.gumwoo.defenseloop.incident.DetectedIncidents;
import io.github.gumwoo.defenseloop.incident.IncidentTransitions;
import java.time.Duration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.util.Assert;

/** 연결 시험으로 사건을 만든다. 탐지를 켰고 시험할 네임스페이스도 적었을 때만 돈다. */
@Configuration(proxyBeanMethods = false)
@ConditionalOnProperty({"defenseloop.detection.enabled", "defenseloop.connectivity.asset-id"})
@EnableConfigurationProperties(NetworkDetectionConfiguration.Properties.class)
class NetworkDetectionConfiguration {

    /**
     * @param interval 시험이 끝나고 다음 시험까지 쉬는 시간
     * @param confirmAfter 허용되지 않은 통신이 열린 것을 보고 다시 시험하기까지 기다리는 시간
     */
    @ConfigurationProperties("defenseloop.detection.network")
    record Properties(
            @DefaultValue("1m") Duration interval,
            @DefaultValue("5s") Duration confirmAfter) {

        Properties {
            Assert.isTrue(interval.isPositive(), "defenseloop.detection.network.interval must be positive");
            Assert.isTrue(
                    !confirmAfter.isNegative(), "defenseloop.detection.network.confirm-after must not be negative");
        }
    }

    @Bean
    NetworkWatch networkWatch(
            Properties properties,
            ConnectivityRuns connectivity,
            IncidentEvidence evidence,
            DetectedIncidents incidents,
            IncidentTransitions transitions,
            JdbcClient jdbc,
            TransactionTemplate transaction) {
        return new NetworkWatch(
                connectivity,
                new NetworkIncidents(connectivity, evidence, incidents, transitions, jdbc, transaction),
                properties.interval(),
                properties.confirmAfter());
    }
}
