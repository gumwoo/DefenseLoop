package io.github.gumwoo.defenseloop.execution;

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
import org.springframework.web.client.RestClient;

/** 로컬 Coraza 어댑터. defenseloop.execution.coraza 설정이 있을 때만 만든다. */
@Configuration(proxyBeanMethods = false)
@ConditionalOnProperty("defenseloop.execution.coraza.asset-id")
@EnableConfigurationProperties(CorazaConfiguration.Properties.class)
class CorazaConfiguration {

    /**
     * @param assetId 이 WAF의 자산 ID(asset.id)
     * @param token 실행기 서비스 계정(waf-executor)의 토큰
     * @param tokenFile 토큰 대신, Pod에 붙은 토큰 파일. 둘 중 하나만 준다
     * @param sslBundle API 서버의 CA가 든 SSL 번들 이름(spring.ssl.bundle)
     * @param wafUrl Coraza 주소. 표지 요청과 재검증 요청을 여기로 보낸다
     */
    @ConfigurationProperties("defenseloop.execution.coraza")
    record Properties(
            String assetId,
            URI kubernetesUrl,
            String token,
            Path tokenFile,
            String sslBundle,
            URI wafUrl,
            String namespace,
            String configMap) {

        Properties {
            Assert.hasText(assetId, "defenseloop.execution.coraza.asset-id is required");
            Assert.notNull(kubernetesUrl, "defenseloop.execution.coraza.kubernetes-url is required");
            Assert.hasText(sslBundle, "defenseloop.execution.coraza.ssl-bundle is required");
            Assert.notNull(wafUrl, "defenseloop.execution.coraza.waf-url is required");
            Assert.hasText(namespace, "defenseloop.execution.coraza.namespace is required");
            Assert.hasText(configMap, "defenseloop.execution.coraza.config-map is required");
        }
    }

    @Bean
    CorazaAdapter corazaAdapter(Properties properties, SslBundles sslBundles) {
        RestClient kubernetes = KubernetesClient.create(
                properties.kubernetesUrl(),
                new KubernetesClient.Token(properties.token(), properties.tokenFile()),
                sslBundles.getBundle(properties.sslBundle()));
        return new CorazaAdapter(
                properties.assetId(),
                kubernetes,
                PolicyProbe.client(),
                properties.wafUrl(),
                properties.namespace(),
                properties.configMap());
    }
}
