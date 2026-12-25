package io.github.gumwoo.defenseloop.detection;

import static org.mockito.Mockito.mock;

import io.github.gumwoo.defenseloop.evidence.IncidentEvidence;
import io.github.gumwoo.defenseloop.incident.DetectedIncidents;
import io.github.gumwoo.defenseloop.incident.IncidentTransitions;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.transaction.support.TransactionTemplate;

/** 탐지 설정 하나만 띄운다. 사건을 만드는 데 필요한 것은 모두 대역이다. */
final class DetectionContext {

    private DetectionContext() {}

    static ApplicationContextRunner with(Class<?> configuration) {
        return new ApplicationContextRunner()
                .withUserConfiguration(configuration)
                .withBean(IncidentEvidence.class, () -> mock())
                .withBean(DetectedIncidents.class, () -> mock())
                .withBean(IncidentTransitions.class, () -> mock())
                .withBean(JdbcClient.class, () -> mock())
                .withBean(TransactionTemplate.class, () -> mock());
    }
}
