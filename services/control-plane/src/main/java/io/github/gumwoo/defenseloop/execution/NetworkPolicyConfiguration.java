package io.github.gumwoo.defenseloop.execution;

import io.github.gumwoo.defenseloop.kubernetes.KubernetesClient;
import java.net.URI;
import java.nio.file.Path;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.ssl.SslBundle;
import org.springframework.boot.ssl.SslBundles;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.util.Assert;

/** NetworkPolicy를 고칠 네임스페이스 하나. defenseloop.network-policy 설정이 있을 때만 만든다. */
@Configuration(proxyBeanMethods = false)
@ConditionalOnProperty("defenseloop.network-policy.asset-id")
@EnableConfigurationProperties(NetworkPolicyConfiguration.Properties.class)
class NetworkPolicyConfiguration {

    /**
     * @param assetId 이 네임스페이스의 자산 ID(asset.id). defenseloop.connectivity.asset-id와 같아야 한다
     * @param token 실행기 서비스 계정(network-policy-executor)의 토큰
     * @param tokenFile 토큰 대신, Pod에 붙은 토큰 파일. 둘 중 하나만 준다
     * @param sslBundle API 서버의 CA가 든 SSL 번들 이름(spring.ssl.bundle)
     */
    @ConfigurationProperties("defenseloop.network-policy")
    record Properties(
            String assetId, String namespace, URI kubernetesUrl, String token, Path tokenFile, String sslBundle) {

        Properties {
            Assert.hasText(assetId, "defenseloop.network-policy.asset-id is required");
            Assert.hasText(namespace, "defenseloop.network-policy.namespace is required");
            Assert.notNull(kubernetesUrl, "defenseloop.network-policy.kubernetes-url is required");
            Assert.hasText(sslBundle, "defenseloop.network-policy.ssl-bundle is required");
        }
    }

    @Bean
    NetworkPolicyAdapter networkPolicyAdapter(Properties properties, SslBundles sslBundles) {
        SslBundle ca = sslBundles.getBundle(properties.sslBundle());
        KubernetesClient.Token token = new KubernetesClient.Token(properties.token(), properties.tokenFile());
        return new NetworkPolicyAdapter(
                properties.assetId(),
                KubernetesClient.create(properties.kubernetesUrl(), token, ca),
                properties.namespace());
    }
}
