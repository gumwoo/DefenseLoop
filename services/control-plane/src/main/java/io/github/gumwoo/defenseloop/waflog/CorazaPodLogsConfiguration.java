package io.github.gumwoo.defenseloop.waflog;

import io.github.gumwoo.defenseloop.kubernetes.KubernetesClient;
import java.net.URI;
import java.nio.file.Path;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.ssl.SslBundles;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.util.Assert;

/** 로컬 Coraza의 로그를 읽는 곳. defenseloop.waflog.coraza 설정이 있을 때만 만든다. */
@Configuration(proxyBeanMethods = false)
@ConditionalOnProperty("defenseloop.waflog.coraza.asset-id")
@EnableConfigurationProperties({CorazaPodLogsConfiguration.Properties.class, AccountTokens.class})
class CorazaPodLogsConfiguration {

    /**
     * @param assetId 로그를 남긴 WAF의 자산 ID(asset.id)
     * @param token 로그를 읽는 서비스 계정(waf-log-reader)의 토큰. 클러스터 밖에서 띄울 때는 정책을 바꾸는 실행기의 토큰과 다르다
     * @param tokenFile 토큰 대신, Pod에 붙은 토큰 파일. 둘 중 하나만 준다
     * @param sslBundle API 서버의 CA가 든 SSL 번들 이름(spring.ssl.bundle)
     * @param podLabel Coraza Pod를 고르는 라벨. 이름=값
     */
    @ConfigurationProperties("defenseloop.waflog.coraza")
    record Properties(
            String assetId,
            URI kubernetesUrl,
            String token,
            Path tokenFile,
            String sslBundle,
            String namespace,
            String podLabel,
            String container) {

        Properties {
            Assert.hasText(assetId, "defenseloop.waflog.coraza.asset-id is required");
            Assert.notNull(kubernetesUrl, "defenseloop.waflog.coraza.kubernetes-url is required");
            Assert.hasText(sslBundle, "defenseloop.waflog.coraza.ssl-bundle is required");
            Assert.hasText(namespace, "defenseloop.waflog.coraza.namespace is required");
            Assert.hasText(podLabel, "defenseloop.waflog.coraza.pod-label is required");
            Assert.hasText(container, "defenseloop.waflog.coraza.container is required");
        }
    }

    @Bean
    WafLogSource corazaPodLogs(Properties properties, SslBundles sslBundles, WafLogIngest ingest) {
        return new CorazaPodLogs(
                properties.assetId(),
                KubernetesClient.create(
                        properties.kubernetesUrl(),
                        new KubernetesClient.Token(properties.token(), properties.tokenFile()),
                        sslBundles.getBundle(properties.sslBundle())),
                properties.namespace(),
                properties.podLabel(),
                properties.container(),
                ingest);
    }
}
