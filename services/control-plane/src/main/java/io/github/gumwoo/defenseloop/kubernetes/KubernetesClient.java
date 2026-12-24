package io.github.gumwoo.defenseloop.kubernetes;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import org.springframework.boot.ssl.SslBundle;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.util.Assert;
import org.springframework.util.StringUtils;
import org.springframework.web.client.RestClient;

/** API 서버 주소와 서비스 계정 토큰을 넣은 클라이언트를 만든다. */
public final class KubernetesClient {

    /** 호출 하나의 최대 시간. 정책을 쓰는 호출은 작업의 lease(defenseloop.response.lease)보다 짧게 끝나야 한다. */
    private static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(3);

    private static final Duration READ_TIMEOUT = Duration.ofSeconds(7);

    private KubernetesClient() {}

    /**
     * 서비스 계정의 토큰. 값은 예외 메시지에 넣지 않는다.
     *
     * @param value 발급해 둔 토큰. 앱이 클러스터 밖에 있을 때 쓴다
     * @param file Pod에 붙은 토큰 파일. kubelet이 만료 전에 새 토큰으로 바꾸므로 부를 때마다 다시 읽는다
     */
    public record Token(String value, Path file) {

        public Token {
            Assert.isTrue(
                    StringUtils.hasText(value) != (file != null), "exactly one of token and token-file is required");
        }

        String read() {
            String token;
            try {
                token = file == null ? value : Files.readString(file).strip();
            } catch (IOException e) {
                throw new UncheckedIOException("cannot read the kubernetes token file", e);
            }
            // 줄바꿈이 섞이면 HTTP 클라이언트가 헤더 값을 그대로 담은 예외를 던져 토큰이 로그에 남는다. 환경 변수가 없어 ${CORAZA_TOKEN}이 그대로
            // 들어온 경우도 여기서 걸린다.
            Assert.isTrue(
                    token.matches("[A-Za-z0-9._~+/=-]+"),
                    "kubernetes token is not a bearer token (unset variable, space or line break?)");
            return token;
        }

        /** record가 만드는 것은 토큰을 그대로 찍는다. */
        @Override
        public String toString() {
            return "Token[" + (file == null ? "value" : file) + "]";
        }
    }

    /**
     * @param url API 서버 주소. 토큰을 보내므로 https여야 한다
     * @param ca API 서버의 CA가 든 SSL 번들
     */
    public static RestClient create(URI url, Token token, SslBundle ca) {
        Assert.isTrue("https".equals(url.getScheme()), "kubernetes-url must be https: the token is sent to it");
        token.read(); // 틀린 토큰은 처음 부를 때가 아니라 시작할 때 드러난다.
        JdkClientHttpRequestFactory requests = new JdkClientHttpRequestFactory(HttpClient.newBuilder()
                .sslContext(ca.createSslContext())
                .connectTimeout(CONNECT_TIMEOUT)
                .build());
        requests.setReadTimeout(READ_TIMEOUT);
        return RestClient.builder()
                .baseUrl(url)
                .defaultRequest(request -> request.headers(headers -> headers.setBearerAuth(token.read())))
                .requestFactory(requests)
                .build();
    }
}
