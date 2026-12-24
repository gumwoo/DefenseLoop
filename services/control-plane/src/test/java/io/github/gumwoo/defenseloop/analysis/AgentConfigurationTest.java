package io.github.gumwoo.defenseloop.analysis;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.timeout;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import io.github.gumwoo.defenseloop.evidence.IncidentEvidence;
import io.github.gumwoo.defenseloop.incident.IncidentTransitions;
import io.github.gumwoo.defenseloop.incident.ResponsePlans;
import io.github.gumwoo.defenseloop.jobs.JobQueue;
import io.github.gumwoo.defenseloop.validation.PlanValidator;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.transaction.support.TransactionTemplate;

class AgentConfigurationTest {

    private static final String URL = "defenseloop.analysis.agent.url=http://127.0.0.1:8091";

    private final ApplicationContextRunner context = new ApplicationContextRunner()
            .withUserConfiguration(AgentConfiguration.class)
            .withBean(JobQueue.class, () -> mock())
            .withBean(ResponsePlans.class, () -> mock())
            .withBean(IncidentEvidence.class, () -> mock())
            .withBean(IncidentTransitions.class, () -> mock())
            .withBean(AnalysisIntake.class, () -> mock())
            .withBean(PlanValidator.class, () -> new PlanValidator(List.of()))
            .withBean(JdbcClient.class, () -> mock())
            .withBean(TransactionTemplate.class, () -> mock());

    @Test
    void runsOnlyWithAnAddress() {
        context.run(app -> assertThat(app).doesNotHaveBean(AgentAnalysisWorker.class));
        context.withPropertyValues(URL).run(app -> assertThat(app).hasSingleBean(AgentAnalysisWorker.class));
    }

    @Test
    void doesNotStartTogetherWithTheRules() {
        context.withPropertyValues(URL, "defenseloop.analysis.rules.enabled=true")
                .run(app -> assertThat(app).getFailure().rootCause().hasMessageContaining("are both set"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "127.0.0.1", "/analyze", "ftp://127.0.0.1"})
    void doesNotStartWithAnAddressItCannotCall(String url) {
        context.withPropertyValues("defenseloop.analysis.agent.url=" + url)
                .run(app -> assertThat(app).getFailure().rootCause().hasMessageContaining("must be an http(s) URL"));
    }

    /** 큐가 받지 않는 lease로 뜨면 아무 사건도 가져가지 못한다. */
    @Test
    void doesNotStartWithALeaseTheQueueRefuses() {
        context.withPropertyValues(URL, "defenseloop.analysis.agent.lease=500ms")
                .run(app -> assertThat(app).getFailure().rootCause().hasMessageContaining("lease must be at least 1s"));
    }

    @Test
    void keepsLookingAfterAnException() {
        context.withPropertyValues(URL, "defenseloop.analysis.agent.interval=10ms")
                .run(app -> {
                    JdbcClient jdbc = app.getBean(JdbcClient.class);
                    when(jdbc.sql(anyString())).thenThrow(new IllegalStateException("DB가 잠시 끊김"));

                    app.getBean(AgentAnalysisWorker.class).start();

                    verify(jdbc, timeout(5000).atLeast(3)).sql(anyString());
                });
    }
}
