package io.github.gumwoo.defenseloop.collector;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpClient.Redirect;
import java.time.Duration;
import java.util.Map;
import org.springframework.http.client.ClientHttpResponse;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.web.client.ResourceAccessException;
import org.springframework.web.client.RestClient;

/** 공개 피드를 받는 HTTP 클라이언트. 크기와 시간을 제한한다. */
final class SourceClient {

    static final int MAX_BYTES = 16 * 1024 * 1024;

    private static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(5);
    /** 본문을 다 받을 때까지의 시간. */
    private static final Duration READ_TIMEOUT = Duration.ofSeconds(60);
    /** 기본값은 Java 버전이 들어간다. 누가 부르는지는 적지 않는다. */
    private static final String USER_AGENT = "vulnerability-feed-collector";

    private final RestClient http;
    private final int maxBytes;

    private SourceClient(Redirect redirect, Map<String, String> headers, Duration readTimeout, int maxBytes) {
        JdkClientHttpRequestFactory requests = new JdkClientHttpRequestFactory(HttpClient.newBuilder()
                .connectTimeout(CONNECT_TIMEOUT)
                .followRedirects(redirect)
                .build());
        requests.setReadTimeout(readTimeout);
        this.http = RestClient.builder()
                .requestFactory(requests)
                .defaultHeader("User-Agent", USER_AGENT)
                .defaultHeaders(all -> headers.forEach(all::set))
                .build();
        this.maxBytes = maxBytes;
    }

    static SourceClient create() {
        return withHeaders(Map.of());
    }

    /** headers에 키가 있을 수 있으므로 리다이렉트를 따라가지 않는다. */
    static SourceClient withHeaders(Map<String, String> headers) {
        return new SourceClient(Redirect.NEVER, headers, READ_TIMEOUT, MAX_BYTES);
    }

    /** https에서 http로 넘기는 것은 따라가지 않는다. */
    static SourceClient followingRedirects() {
        return new SourceClient(Redirect.NORMAL, Map.of(), READ_TIMEOUT, MAX_BYTES);
    }

    static SourceClient limitedTo(Duration readTimeout, int maxBytes) {
        return new SourceClient(Redirect.NEVER, Map.of(), readTimeout, maxBytes);
    }

    /** @throws SourceException 200이 아니거나, 너무 크거나, 시간 안에 다 받지 못함 */
    byte[] get(URI uri) {
        try {
            return http.get().uri(uri).exchange((request, response) -> read(response));
        } catch (ResourceAccessException e) {
            Throwable cause = e.getCause() == null ? e : e.getCause();
            throw new SourceException.Unavailable(
                    "응답을 받지 못함(" + cause.getClass().getSimpleName() + ")");
        }
    }

    private byte[] read(ClientHttpResponse response) throws IOException {
        // 여기서 닫지 않으면 RestClient가 응답을 닫으면서 남은 본문을 끝까지 받는다.
        try (InputStream in = response.getBody()) {
            int status = response.getStatusCode().value();
            if (status == 403 || status == 429 || status >= 500) {
                throw new SourceException.Unavailable("HTTP " + status);
            }
            if (status != 200) {
                throw new SourceException("HTTP " + status);
            }
            byte[] body = in.readNBytes(maxBytes + 1);
            if (body.length > maxBytes) {
                throw new SourceException("응답이 " + maxBytes + "바이트보다 큼");
            }
            return body;
        }
    }
}
