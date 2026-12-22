package io.github.gumwoo.defenseloop.execution;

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

    /** 호출 하나의 최대 시간. 한 작업이 네 번까지 부르므로 작업의 lease(ResponseWorker)보다 충분히 짧아야 한다. */
    private static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(3);

    private static final Duration READ_TIMEOUT = Duration.ofSeconds(7);

    /**
     * @param assetId 이 WAF의 자산 ID(asset.id)
     * @param token 실행기 서비스 계정(waf-executor)의 토큰
     * @param sslBundle API 서버의 CA가 든 SSL 번들 이름(spring.ssl.bundle)
     * @param wafUrl Coraza에 표지 요청을 보낼 주소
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
            // 토큰은 메시지에 넣지 않는다.
            Assert.hasText(token, "defenseloop.execution.coraza.token is required");
            // 줄바꿈이 섞이면 HTTP 클라이언트가 헤더 값을 그대로 담은 예외를 던져 토큰이 로그에 남는다. 환경 변수가 없어 ${CORAZA_TOKEN}이 그대로
            // 들어온 경우도 여기서 걸린다.
            Assert.isTrue(
                    token.matches("[A-Za-z0-9._~+/=-]+"),
                    "defenseloop.execution.coraza.token is not a bearer token (unset variable, space or line break?)");
            Assert.isTrue(
                    "https".equals(kubernetesUrl.getScheme()),
                    "defenseloop.execution.coraza.kubernetes-url must be https: the token is sent to it");
            Assert.hasText(sslBundle, "defenseloop.execution.coraza.ssl-bundle is required");
            Assert.notNull(wafUrl, "defenseloop.execution.coraza.waf-url is required");
            Assert.hasText(namespace, "defenseloop.execution.coraza.namespace is required");
            Assert.hasText(configMap, "defenseloop.execution.coraza.config-map is required");
        }
    }

    @Bean
    CorazaAdapter corazaAdapter(Properties properties, SslBundles sslBundles) {
        RestClient kubernetes = RestClient.builder()
                .baseUrl(properties.kubernetesUrl())
                .defaultHeaders(headers -> headers.setBearerAuth(properties.token()))
                .requestFactory(requestFactory(HttpClient.newBuilder()
                        .sslContext(sslBundles.getBundle(properties.sslBundle()).createSslContext())))
                .build();
        RestClient waf = RestClient.builder()
                .baseUrl(properties.wafUrl())
                // 기본값(HTTP/2)이면 암호화하지 않은 연결에서 HTTP/2로 바꾸자는 헤더를 붙인다. 검사할 요청에 쓸데없는 헤더를 넣지 않는다.
                .requestFactory(requestFactory(HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1)))
                .build();
        return new CorazaAdapter(properties.assetId(), kubernetes, waf, properties.namespace(), properties.configMap());
    }

    private static JdkClientHttpRequestFactory requestFactory(HttpClient.Builder client) {
        JdkClientHttpRequestFactory factory = new JdkClientHttpRequestFactory(
                client.connectTimeout(CONNECT_TIMEOUT).build());
        factory.setReadTimeout(READ_TIMEOUT);
        return factory;
    }
}
