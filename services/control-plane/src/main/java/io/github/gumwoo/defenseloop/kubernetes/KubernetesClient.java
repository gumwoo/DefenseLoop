package io.github.gumwoo.defenseloop.kubernetes;

import java.net.URI;
import java.net.http.HttpClient;
import java.time.Duration;
import org.springframework.boot.ssl.SslBundle;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.util.Assert;
import org.springframework.web.client.RestClient;

/** API 서버 주소와 서비스 계정 토큰을 넣은 클라이언트를 만든다. */
public final class KubernetesClient {

    /** 호출 하나의 최대 시간. 정책을 쓰는 호출은 작업의 lease(defenseloop.response.lease)보다 짧게 끝나야 한다. */
    private static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(3);

    private static final Duration READ_TIMEOUT = Duration.ofSeconds(7);

    private KubernetesClient() {}

    /**
     * @param url API 서버 주소. 토큰을 보내므로 https여야 한다
     * @param token 서비스 계정의 토큰. 예외 메시지에 넣지 않는다
     * @param ca API 서버의 CA가 든 SSL 번들
     */
    public static RestClient create(URI url, String token, SslBundle ca) {
        Assert.isTrue("https".equals(url.getScheme()), "kubernetes-url must be https: the token is sent to it");
        // 줄바꿈이 섞이면 HTTP 클라이언트가 헤더 값을 그대로 담은 예외를 던져 토큰이 로그에 남는다. 환경 변수가 없어 ${CORAZA_TOKEN}이 그대로
        // 들어온 경우도 여기서 걸린다.
        Assert.isTrue(
                token.matches("[A-Za-z0-9._~+/=-]+"),
                "kubernetes token is not a bearer token (unset variable, space or line break?)");
        JdkClientHttpRequestFactory requests = new JdkClientHttpRequestFactory(HttpClient.newBuilder()
                .sslContext(ca.createSslContext())
                .connectTimeout(CONNECT_TIMEOUT)
                .build());
        requests.setReadTimeout(READ_TIMEOUT);
        return RestClient.builder()
                .baseUrl(url)
                .defaultHeaders(headers -> headers.setBearerAuth(token))
                .requestFactory(requests)
                .build();
    }
}
