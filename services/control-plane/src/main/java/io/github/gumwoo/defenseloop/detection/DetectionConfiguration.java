package io.github.gumwoo.defenseloop.detection;

import io.github.gumwoo.defenseloop.detection.WafIncidents.Limits;
import io.github.gumwoo.defenseloop.detection.WafIncidents.Waf;
import io.github.gumwoo.defenseloop.evidence.IncidentEvidence;
import io.github.gumwoo.defenseloop.incident.DetectedIncidents;
import io.github.gumwoo.defenseloop.incident.IncidentTransitions;
import io.github.gumwoo.defenseloop.waflog.IncidentRequests;
import io.github.gumwoo.defenseloop.waflog.LookupRequests;
import io.github.gumwoo.defenseloop.waflog.WafLogSource;
import java.time.Duration;
import java.time.InstantSource;
import java.util.List;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.util.Assert;

/** WAF 하나의 로그로 사건을 만든다. defenseloop.detection.enabled가 true일 때만 돈다. */
@Configuration(proxyBeanMethods = false)
@ConditionalOnProperty("defenseloop.detection.enabled")
@EnableConfigurationProperties({DetectionConfiguration.Properties.class, LookupProperties.class})
class DetectionConfiguration {

    /**
     * 기본값은 재서 고른 것이 아니라 정한 값이다.
     *
     * @param wafAssetId 로그를 남기고 대응을 적용할 WAF(asset.id)
     * @param appAssetId WAF 뒤에 있는 앱(asset.id)
     * @param interval 로그를 읽는 간격
     * @param gathering 사건을 만들고 이만큼 요청을 모은 뒤 근거를 붙인다
     * @param maxEvidence 사건 하나에 근거로 붙일 요청 수
     * @param maxOpenPaths 규칙과 통과 여부가 같은 열린 사건이 이만큼 있으면, 새 경로는 사건 하나에 모은다
     */
    @ConfigurationProperties("defenseloop.detection")
    record Properties(
            String wafAssetId,
            String appAssetId,
            @DefaultValue("1m") Duration interval,
            @DefaultValue("1m") Duration gathering,
            @DefaultValue("20") int maxEvidence,
            @DefaultValue("10") int maxOpenPaths) {

        Properties {
            Assert.hasText(wafAssetId, "defenseloop.detection.waf-asset-id is required");
            Assert.hasText(appAssetId, "defenseloop.detection.app-asset-id is required");
            Assert.isTrue(interval.isPositive(), "defenseloop.detection.interval must be positive");
            Assert.isTrue(!gathering.isNegative(), "defenseloop.detection.gathering must not be negative");
            Assert.isTrue(maxEvidence > 0, "defenseloop.detection.max-evidence must be positive");
            Assert.isTrue(maxOpenPaths > 0, "defenseloop.detection.max-open-paths must be positive");
        }
    }

    @Bean
    WafIncidents wafIncidents(
            Properties properties,
            LookupProperties lookups,
            List<WafLogSource> logs,
            IncidentRequests requests,
            LookupRequests lookupRequests,
            IncidentEvidence evidence,
            DetectedIncidents incidents,
            IncidentTransitions transitions,
            JdbcClient jdbc,
            TransactionTemplate transaction) {
        return new WafIncidents(
                waf(properties, logs),
                new Limits(properties.gathering(), properties.maxEvidence(), properties.maxOpenPaths()),
                new LookupValues(lookups.endpoints()),
                requests,
                lookupRequests,
                evidence,
                incidents,
                transitions,
                jdbc,
                transaction);
    }

    @Bean
    LookupIncidents lookupIncidents(
            Properties properties,
            LookupProperties lookups,
            List<WafLogSource> logs,
            LookupRequests requests,
            IncidentEvidence evidence,
            DetectedIncidents incidents,
            IncidentTransitions transitions,
            JdbcClient jdbc,
            TransactionTemplate transaction) {
        return new LookupIncidents(
                waf(properties, logs), lookups, requests, evidence, incidents, transitions, jdbc, transaction);
    }

    /** 재검증도 같은 로그를 읽는다. 서로 읽던 자리를 잃거나 기다리지 않게 따로 읽는다. */
    @Bean
    WafLogWatch wafLogWatch(
            Properties properties,
            List<WafLogSource> logs,
            WafIncidents incidents,
            LookupIncidents lookups,
            JdbcClient jdbc) {
        return new WafLogWatch(
                source(properties, logs).newReader(),
                incidents,
                lookups,
                properties.interval(),
                jdbc,
                InstantSource.system());
    }

    private static Waf waf(Properties properties, List<WafLogSource> logs) {
        return new Waf(source(properties, logs).format(), properties.wafAssetId(), properties.appAssetId());
    }

    /** 읽을 로그가 없으면 시작하지 않는다. 켜 두었는데 사건이 조용히 안 생기는 일을 막는다. */
    private static WafLogSource source(Properties properties, List<WafLogSource> logs) {
        return logs.stream()
                .filter(candidate -> candidate.assetId().equals(properties.wafAssetId()))
                .findFirst()
                .orElseThrow(() -> new IllegalStateException("no WAF log source for " + properties.wafAssetId()));
    }
}
