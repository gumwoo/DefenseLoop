package io.github.gumwoo.defenseloop.execution;

import io.github.gumwoo.defenseloop.kubernetes.KubernetesClient;
import java.net.URI;
import java.net.http.HttpClient;
import java.time.Duration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.ssl.SslBundles;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.util.Assert;
import org.springframework.web.client.RestClient;

/** 로컬 Coraza 어댑터. defenseloop.execution.coraza 설정이 있을 때만 만든다. */
@Configuration(proxyBeanMethods = false)
@ConditionalOnProperty("defenseloop.execution.coraza.asset-id")
@EnableConfigurationProperties(CorazaConfiguration.Properties.class)
class CorazaConfiguration {

    /** 표지 요청 하나의 최대 시간. */
    private static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(3);

    private static final Duration READ_TIMEOUT = Duration.ofSeconds(7);

    /**
     * @param assetId 이 WAF의 자산 ID(asset.id)
     * @param token 실행기 서비스 계정(waf-executor)의 토큰
     * @param sslBundle API 서버의 CA가 든 SSL 번들 이름(spring.ssl.bundle)
     * @param wafUrl Coraza 주소. 표지 요청과 재검증 요청을 여기로 보낸다
     */
    @ConfigurationProperties("defenseloop.execution.coraza")
    record Properties(
            String assetId,
            URI kubernetesUrl,
            String token,
            String sslBundle,
            URI wafUrl,
            String namespace,
            String configMap) {

        Properties {
            Assert.hasText(assetId, "defenseloop.execution.coraza.asset-id is required");
            Assert.notNull(kubernetesUrl, "defenseloop.execution.coraza.kubernetes-url is required");
            Assert.hasText(token, "defenseloop.execution.coraza.token is required"); // 값은 메시지에 넣지 않는다.
            Assert.hasText(sslBundle, "defenseloop.execution.coraza.ssl-bundle is required");
            Assert.notNull(wafUrl, "defenseloop.execution.coraza.waf-url is required");
            Assert.hasText(namespace, "defenseloop.execution.coraza.namespace is required");
            Assert.hasText(configMap, "defenseloop.execution.coraza.config-map is required");
        }
    }

    @Bean
    CorazaAdapter corazaAdapter(Properties properties, SslBundles sslBundles) {
        RestClient kubernetes = KubernetesClient.create(
                properties.kubernetesUrl(), properties.token(), sslBundles.getBundle(properties.sslBundle()));
        JdkClientHttpRequestFactory requests = new JdkClientHttpRequestFactory(HttpClient.newBuilder()
                // 기본값(HTTP/2)이면 암호화하지 않은 연결에서 HTTP/2로 바꾸자는 헤더를 붙인다. 검사할 요청에 쓸데없는 헤더를 넣지 않는다.
                .version(HttpClient.Version.HTTP_1_1)
                .connectTimeout(CONNECT_TIMEOUT)
                .build());
        requests.setReadTimeout(READ_TIMEOUT);
        RestClient waf = RestClient.builder()
                .baseUrl(properties.wafUrl())
                .requestFactory(requests)
                .build();
        return new CorazaAdapter(
                properties.assetId(),
                kubernetes,
                waf,
                properties.wafUrl(),
                properties.namespace(),
                properties.configMap());
    }
}
