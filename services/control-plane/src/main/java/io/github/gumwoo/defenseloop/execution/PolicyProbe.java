package io.github.gumwoo.defenseloop.execution;

import java.net.URI;
import java.net.http.HttpClient;
import java.time.Duration;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.web.client.RestClient;

/**
 * 어느 정책이 켜져 있는지 묻는 표지 요청. WAF는 정책마다 다른 값(표지)을 갖고 있다가, 이 헤더로 같은 값이 오면 다른 규칙보다 먼저 418을 돌려준다.
 */
final class PolicyProbe {

    static final String HEADER = "X-DefenseLoop-Policy-Sha256";
    static final int MATCHED = 418;

    private static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(3);
    private static final Duration READ_TIMEOUT = Duration.ofSeconds(7);

    private PolicyProbe() {}

    static RestClient client() {
        JdkClientHttpRequestFactory requests = new JdkClientHttpRequestFactory(HttpClient.newBuilder()
                // 기본값(HTTP/2)이면 암호화하지 않은 연결에서 HTTP/2로 바꾸자는 헤더를 붙인다. 검사할 요청에 쓸데없는 헤더를 넣지 않는다.
                .version(HttpClient.Version.HTTP_1_1)
                .connectTimeout(CONNECT_TIMEOUT)
                .build());
        requests.setReadTimeout(READ_TIMEOUT);
        return RestClient.builder().requestFactory(requests).build();
    }

    /** @return 표지가 이 값인 정책으로 검사하고 있으면 true */
    static boolean matches(RestClient client, URI waf, String marker) {
        return client.get()
                .uri(waf.resolve("/"))
                .header(HEADER, marker)
                .exchange((request, response) -> response.getStatusCode().value() == MATCHED);
    }
}
