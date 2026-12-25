package io.github.gumwoo.defenseloop.response;

import io.github.gumwoo.defenseloop.audit.AuditLog;
import io.github.gumwoo.defenseloop.incident.IncidentTransitions;
import io.github.gumwoo.defenseloop.incident.ResponsePlans;
import io.github.gumwoo.defenseloop.jobs.JobQueue;
import java.time.Duration;
import java.util.Map;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.io.Resource;
import org.springframework.scheduling.annotation.EnableScheduling;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.util.Assert;

@Configuration(proxyBeanMethods = false)
@EnableScheduling
@EnableConfigurationProperties(ResponseConfiguration.Properties.class)
class ResponseConfiguration {

    /**
     * @param confirmInterval 쓴 정책이 켜졌는지, WAF 로그가 다 왔는지, 모름으로 나온 통신이 이제 시험되는지 다시 볼 때까지의 간격
     * @param maxPropagationWait 정책을 쓴 뒤 켜지기를 기다리는 시간. 지나면 WAF는 되돌리고, 네트워크 정책은 재검증으로 판정한다
     * @param maxLogWait 요청 세트를 보내기 시작한 뒤 이 시간이 지나도 WAF 로그가 다 오지 않으면 사람에게 넘긴다. 로그가
     *     늦게 오는 AWS WAF에 맞춘 기본값이다
     * @param maxRetestWait 네트워크 정책을 쓴 뒤 이 시간이 지나도 재검증에 모르는 결과가 남으면 사람에게 넘긴다
     * @param busyRetryInterval 같은 자산을 다른 사건이 바꾸는 중일 때 다시 시도할 때까지의 간격
     * @param lease 워커가 죽었을 때 이 시간이 지나면 다시 가져간다. 살아 있는 워커는 1/3마다 늘린다. 정책을 쓰는 호출 하나의 시간 제한(약 10초)보다 길어야 한다
     * @param maxRuleChanges 대응안 하나가 바꿀 수 있는 규칙 수. 넘으면 사람에게 넘긴다
     * @param normalRequestRules WAF(자산 ID)마다 정상 요청에 걸린 규칙을 적은 파일
     * @param requestSet 재검증에 보낼 요청 세트의 manifest.json. 세트 파일은 같은 폴더에 있다
     */
    @ConfigurationProperties("defenseloop.response")
    record Properties(
            @DefaultValue("5s") Duration confirmInterval,
            @DefaultValue("5m") Duration maxPropagationWait,
            @DefaultValue("15m") Duration maxLogWait,
            @DefaultValue("10m") Duration maxRetestWait,
            @DefaultValue("30s") Duration busyRetryInterval,
            @DefaultValue("30s") Duration lease,
            @DefaultValue("10") int maxRuleChanges,
            @DefaultValue Map<String, Resource> normalRequestRules,

            @DefaultValue("classpath:requests/manifest.json")
            Resource requestSet) {

        // 잘못된 값은 정책을 쓴 뒤가 아니라 시작할 때 막는다.
        Properties {
            Assert.isTrue(confirmInterval.isPositive(), "defenseloop.response.confirm-interval must be positive");
            Assert.isTrue(
                    maxPropagationWait.isPositive(), "defenseloop.response.max-propagation-wait must be positive");
            Assert.isTrue(maxLogWait.isPositive(), "defenseloop.response.max-log-wait must be positive");
            Assert.isTrue(maxRetestWait.isPositive(), "defenseloop.response.max-retest-wait must be positive");
            Assert.isTrue(busyRetryInterval.isPositive(), "defenseloop.response.busy-retry-interval must be positive");
            Assert.isTrue(lease.toSeconds() >= 1, "defenseloop.response.lease must be at least 1s");
            Assert.isTrue(maxRuleChanges > 0, "defenseloop.response.max-rule-changes must be positive");
        }
    }

    @Bean
    @ConditionalOnProperty(name = "defenseloop.role", havingValue = "waf-executor", matchIfMissing = true)
    ResponseWorker wafResponseWorker(
            JobQueue jobs,
            ResponsePlans plans,
            IncidentTransitions transitions,
            AuditLog audit,
            PolicyRecords policies,
            WafTarget target,
            Properties properties,
            TransactionTemplate transaction) {
        return new ResponseWorker(jobs, plans, transitions, audit, policies, target, properties, transaction);
    }

    @Bean
    @ConditionalOnProperty(name = "defenseloop.role", havingValue = "network-policy-executor", matchIfMissing = true)
    ResponseWorker networkPolicyResponseWorker(
            JobQueue jobs,
            ResponsePlans plans,
            IncidentTransitions transitions,
            AuditLog audit,
            PolicyRecords policies,
            NetworkPolicyTarget target,
            Properties properties,
            TransactionTemplate transaction) {
        return new ResponseWorker(jobs, plans, transitions, audit, policies, target, properties, transaction);
    }
}
