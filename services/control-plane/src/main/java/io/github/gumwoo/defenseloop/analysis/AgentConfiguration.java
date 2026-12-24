package io.github.gumwoo.defenseloop.analysis;

import io.github.gumwoo.defenseloop.evidence.IncidentEvidence;
import io.github.gumwoo.defenseloop.incident.IncidentTransitions;
import io.github.gumwoo.defenseloop.incident.ResponsePlans;
import io.github.gumwoo.defenseloop.jobs.JobQueue;
import io.github.gumwoo.defenseloop.validation.PlanValidator;
import java.net.URI;
import java.time.Duration;
import java.util.Set;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.util.Assert;

/** 분석 에이전트로 하는 분석. defenseloop.analysis.agent.url이 있을 때만 돈다. */
@Configuration(proxyBeanMethods = false)
@ConditionalOnProperty("defenseloop.analysis.agent.url")
@EnableConfigurationProperties(AgentConfiguration.Properties.class)
class AgentConfiguration {

    /**
     * @param url 분석 에이전트의 주소. 경로는 붙이지 않는다
     * @param interval 분석을 기다리는 사건을 찾는 간격
     * @param timeout 에이전트의 응답을 기다리는 시간. 에이전트가 안에서 기다리는 시간을 더한 것보다 길게 둔다
     * @param lease 작업의 lease. 처리하는 동안 늘리므로 timeout보다 짧아도 된다
     */
    @ConfigurationProperties("defenseloop.analysis.agent")
    record Properties(
            URI url,
            @DefaultValue("5s") Duration interval,
            @DefaultValue("180s") Duration timeout,
            @DefaultValue("30s") Duration lease) {

        Properties {
            Assert.isTrue(
                    url != null
                            && url.getHost() != null
                            && Set.of("http", "https").contains(url.getScheme()),
                    "defenseloop.analysis.agent.url must be an http(s) URL");
            Assert.isTrue(interval.isPositive(), "defenseloop.analysis.agent.interval must be positive");
            Assert.isTrue(timeout.isPositive(), "defenseloop.analysis.agent.timeout must be positive");
            Assert.isTrue(lease.toSeconds() >= 1, "defenseloop.analysis.agent.lease must be at least 1s");
        }
    }

    /** @param rulesEnabled 둘 다 분석을 기다리는 사건을 가져가고, 규칙이 거의 늘 먼저 끝난다. 켜 둔 에이전트가 조용히 안 쓰이는 일을 막는다 */
    @Bean
    AgentAnalysisWorker agentAnalysisWorker(
            Properties properties,
            @Value("${defenseloop.analysis.rules.enabled:false}") boolean rulesEnabled,
            JobQueue jobs,
            ResponsePlans plans,
            IncidentEvidence evidence,
            IncidentTransitions transitions,
            AnalysisIntake intake,
            PlanValidator validator,
            JdbcClient jdbc,
            TransactionTemplate transaction) {
        Assert.state(
                !rulesEnabled, "defenseloop.analysis.agent.url and defenseloop.analysis.rules.enabled are both set");
        return new AgentAnalysisWorker(
                new AgentClient(properties.url(), properties.timeout()),
                properties,
                jobs,
                plans,
                evidence,
                transitions,
                intake,
                validator,
                new ModelCalls(jdbc),
                jdbc,
                transaction);
    }
}
