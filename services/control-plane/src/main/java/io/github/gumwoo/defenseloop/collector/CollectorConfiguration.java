package io.github.gumwoo.defenseloop.collector;

import io.github.gumwoo.defenseloop.evidence.VulnerabilityEvidence;
import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.util.Assert;

/** 취약점 정보 수집기. defenseloop.collector.enabled가 true일 때만 만든다. 꺼져 있으면 인터넷으로 나가는 요청이 없다. */
@Configuration(proxyBeanMethods = false)
@ConditionalOnProperty("defenseloop.collector.enabled")
@EnableConfigurationProperties(CollectorConfiguration.Properties.class)
class CollectorConfiguration {

    private static final Logger log = LoggerFactory.getLogger(CollectorConfiguration.class);

    private static final Duration CVE_LIST_PAUSE = Duration.ofSeconds(1);
    /** NVD가 권하는 간격. 키가 없을 때의 한도(30초에 5건)에도 맞는다. */
    static final Duration NVD_PAUSE = Duration.ofSeconds(6);

    /** @param cveIds KEV에 없어도 받을 CVE */
    @ConfigurationProperties("defenseloop.collector")
    record Properties(@DefaultValue List<String> cveIds) {

        Properties {
            for (String cveId : cveIds) {
                Assert.isTrue(
                        Json.CVE_ID.matcher(cveId).matches(), "defenseloop.collector.cve-ids: not a CVE ID: " + cveId);
            }
        }
    }

    /** 키는 Properties에 넣지 않는다. 설정 객체를 찍는 로그나 오류에 키가 섞이지 않게 한다. */
    @Bean
    VulnerabilityCollector vulnerabilityCollector(
            Properties properties,
            VulnerabilityEvidence evidence,
            CollectionRuns runs,
            @Value("${NVD_API_KEY:}") String nvdApiKey) {
        return new VulnerabilityCollector(
                List.of(
                        new KevFeed(SourceClient.create(), KevFeed.FEED),
                        new EpssFeed(SourceClient.followingRedirects(), EpssFeed.FEED)),
                List.of(
                        new CveListFeed(SourceClient.create(), CveListFeed.RECORDS, CVE_LIST_PAUSE),
                        new NvdFeed(SourceClient.withHeaders(nvdHeaders(nvdApiKey)), NvdFeed.API, NVD_PAUSE)),
                properties.cveIds(),
                evidence,
                runs,
                Clock.systemUTC());
    }

    /** 형식이 틀린 키를 그대로 보내면 HTTP 클라이언트가 키를 담은 예외를 던진다. 키 때문에 앱이 뜨지 않으면 안 되므로 경고만 하고 키 없이 받는다. */
    static Map<String, String> nvdHeaders(String apiKey) {
        if (apiKey.isBlank()) {
            return Map.of();
        }
        if (!apiKey.matches("[0-9A-Za-z-]{1,100}")) {
            log.warn("NVD_API_KEY의 형식이 키가 아니다(공백이나 줄바꿈?). 키 없이 받는다");
            return Map.of();
        }
        return Map.of("apiKey", apiKey);
    }
}
