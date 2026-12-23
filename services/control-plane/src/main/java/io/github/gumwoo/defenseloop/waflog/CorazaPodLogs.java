package io.github.gumwoo.defenseloop.waflog;

import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import org.springframework.http.HttpRequest;
import org.springframework.http.client.ClientHttpResponse;
import org.springframework.web.client.RestClient;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * 로컬 Coraza의 감사 로그. Kubernetes API 서버에서 Pod의 표준 출력을 읽는다.
 *
 * <p>노드의 로그 파일은 16KiB가 넘는 줄을 나눠 적지만 API 서버는 이어 붙여 준다. 시각을 붙여 달라고 하지 않으면 줄 앞에 접두사도 없다.
 */
final class CorazaPodLogs implements WafLogSource {

    /** 요청이 끝나면 바로 남고, 요청을 받은 때가 아니라 로그가 남은 때를 기준으로 읽는다. 늦을 까닭이 거의 없어 여유로만 둔 값이다. */
    private static final Duration MAX_DELAY = Duration.ofMinutes(1);

    private static final JsonMapper JSON = JsonMapper.builder().build();

    private final String assetId;
    private final RestClient kubernetes;
    private final String namespace;
    private final String podLabel;
    private final String container;
    private final WafLogIngest ingest;

    /**
     * @param kubernetes API 서버 주소와 로그를 읽는 계정의 토큰을 넣은 클라이언트
     * @param podLabel Coraza Pod를 고르는 라벨. 이름=값
     */
    CorazaPodLogs(
            String assetId,
            RestClient kubernetes,
            String namespace,
            String podLabel,
            String container,
            WafLogIngest ingest) {
        this.assetId = assetId;
        this.kubernetes = kubernetes;
        this.namespace = namespace;
        this.podLabel = podLabel;
        this.container = container;
        this.ingest = ingest;
    }

    @Override
    public String assetId() {
        return assetId;
    }

    @Override
    public WafLogFormat format() {
        return WafLogFormat.CORAZA_AUDIT_JSON;
    }

    @Override
    public Duration maxDelay() {
        return MAX_DELAY;
    }

    @Override
    public void collect(Duration period) {
        String pods = kubernetes
                .get()
                .uri("/api/v1/namespaces/{namespace}/pods?labelSelector={label}", namespace, podLabel)
                .retrieve()
                .body(String.class);
        for (JsonNode pod : JSON.readTree(pods).path("items")) {
            if (pod.path("status").path("phase").asString().equals("Running")) {
                // 시각이 아니라 지난 시간으로 묻는다. 이쪽과 노드의 시계가 달라도 된다.
                kubernetes
                        .get()
                        .uri(
                                "/api/v1/namespaces/{namespace}/pods/{pod}/log?container={container}&sinceSeconds={seconds}",
                                namespace,
                                pod.path("metadata").path("name").asString(),
                                container,
                                period.toSeconds() + 1)
                        .exchange(this::store);
            }
        }
    }

    private Void store(HttpRequest request, ClientHttpResponse response) throws IOException {
        if (!response.getStatusCode().is2xxSuccessful()) {
            throw new IOException("pod log request failed: " + response.getStatusCode());
        }
        // 다 받은 뒤에 저장한다. 클라이언트의 시간 제한은 본문을 다 읽을 때까지라서, 받으면서 저장하면 줄이 많을 때 중간에 끊긴다. 부르는 쪽은 다시 처음부터 읽으므로 뒤쪽 줄은 계속 읽지
        // 못한다. kubelet이 주는 것은 로그 파일 하나(기본 10Mi)까지다.
        byte[] lines = response.getBody().readAllBytes();
        ingest.ingest(
                format(),
                new BufferedReader(new InputStreamReader(new ByteArrayInputStream(lines), StandardCharsets.UTF_8)));
        return null;
    }
}
