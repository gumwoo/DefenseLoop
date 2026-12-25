package io.github.gumwoo.defenseloop.connectivity;

import io.github.gumwoo.defenseloop.connectivity.NetworkMatrix.Connection;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.Function;
import java.util.stream.Collectors;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.client.ClientHttpResponse;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.web.client.ResourceAccessException;
import org.springframework.web.client.RestClient;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** 서비스마다 하나씩 떠 있는 프로브(deploy/base/shop/probe.py)를 부른다. 답은 정해 둔 값만 받는다. */
final class ProbeClient {

    /** 연결 한 번이 어떻게 끝났는지. 값은 probe.py의 connect와 같아야 한다. */
    enum Attempt {
        CONNECTED,
        TIMEOUT,
        REFUSED,
        UNRESOLVED,
        ERROR
    }

    static final int ATTEMPTS = 3;
    static final int MAX_BYTES = 1024;

    private static final Logger log = LoggerFactory.getLogger(ProbeClient.class);
    private static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(3);
    /** 막힌 통신은 3초씩 세 번이라 9초가 걸린다. */
    private static final Duration READ_TIMEOUT = Duration.ofSeconds(15);

    private static final Map<String, Attempt> KNOWN =
            Arrays.stream(Attempt.values()).collect(Collectors.toMap(Attempt::name, Function.identity()));
    private static final JsonMapper JSON = JsonMapper.builder().build();

    private final Map<String, URI> probes;
    private final RestClient http;

    /** @param probes 서비스 이름마다 프로브의 제어 포트 주소 */
    ProbeClient(Map<String, URI> probes) {
        this(probes, READ_TIMEOUT);
    }

    /** @param readTimeout 답을 끝까지 받는 데 주는 시간. 본문을 조금씩 보내며 끄는 프로브도 이때 끊는다 */
    ProbeClient(Map<String, URI> probes, Duration readTimeout) {
        this.probes = Map.copyOf(probes);
        JdkClientHttpRequestFactory requests = new JdkClientHttpRequestFactory(HttpClient.newBuilder()
                .version(HttpClient.Version.HTTP_1_1) // 프로브는 HTTP/1.1만 안다.
                .connectTimeout(CONNECT_TIMEOUT)
                .followRedirects(HttpClient.Redirect.NEVER)
                .build());
        requests.setReadTimeout(readTimeout);
        this.http = RestClient.builder().requestFactory(requests).build();
    }

    /** 출발지의 프로브에게 목적지로 연결해 보게 한다. @return 답을 받지 못했거나 답의 형식이 다르면 비어 있다 */
    List<Attempt> connect(Connection connection) {
        String target = connection.destination() + ":" + connection.port();
        return get(connection.source(), "/connect?to=" + target, ProbeClient::attempts, List.of());
    }

    /** 이 서비스의 프로브가 살아 있는지. */
    boolean answers(String service) {
        return get(service, "/health", body -> true, false);
    }

    private <T> T get(String service, String path, Function<byte[], T> read, T otherwise) {
        try {
            return http.get()
                    .uri(probes.get(service).resolve(path))
                    .exchange((request, response) -> read(service, response, read, otherwise));
        } catch (ResourceAccessException e) {
            log.debug("{}의 프로브가 답하지 않았다", service, e); // 이어지면 부르는 쪽이 경고를 남긴다.
            return otherwise;
        } catch (RuntimeException e) {
            // JDK는 Content-Length가 숫자가 아니면 NumberFormatException을 그대로 던진다. 프로브 하나 때문에 나머지 시험까지 멈추지 않게 한다.
            // 예외의 메시지에는 프로브가 보낸 값이 들어 있어 남기지 않는다.
            log.warn("{}의 프로브가 보낸 답을 읽지 못했다: {}", service, e.getClass().getName());
            return otherwise;
        }
    }

    private static <T> T read(String service, ClientHttpResponse response, Function<byte[], T> read, T otherwise)
            throws IOException {
        // 여기서 닫지 않으면 RestClient가 응답을 닫으면서 남은 본문을 끝까지 받는다.
        try (InputStream in = response.getBody()) {
            byte[] body = in.readNBytes(MAX_BYTES + 1);
            if (response.getStatusCode().value() == 200 && body.length <= MAX_BYTES) {
                return read.apply(body);
            }
        } catch (JacksonException | IllegalArgumentException e) {
            // 아래에서 형식이 다른 답으로 다룬다. 답의 내용은 남기지 않는다.
        }
        log.warn(
                "{}의 프로브가 정해 둔 형식과 다르게 답했다. HTTP {}",
                service,
                response.getStatusCode().value());
        return otherwise;
    }

    private static List<Attempt> attempts(byte[] body) {
        JsonNode given = JSON.readTree(body).path("attempts");
        if (!given.isArray() || given.isEmpty() || given.size() > ATTEMPTS) {
            throw new IllegalArgumentException("attempts");
        }
        List<Attempt> attempts = given.valueStream()
                .map(it -> it.isString() ? KNOWN.get(it.asString()) : null)
                .toList();
        if (attempts.stream().anyMatch(Objects::isNull)) {
            throw new IllegalArgumentException("attempt");
        }
        return attempts;
    }
}
