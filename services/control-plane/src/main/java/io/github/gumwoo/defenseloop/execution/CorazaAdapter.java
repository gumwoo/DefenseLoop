package io.github.gumwoo.defenseloop.execution;

import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import org.springframework.http.MediaType;
import org.springframework.web.client.HttpClientErrorException;
import org.springframework.web.client.RestClient;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * 로컬 Coraza. 정책은 Kubernetes ConfigMap의 규칙 파일이고, Coraza Pod의 coraza-run.sh가 바뀐 파일을 WAF에 읽힌다.
 *
 * <p>lockToken은 ConfigMap의 resourceVersion이다. API 서버는 이 값이 지금과 다르면 409로 거절한다.
 */
public final class CorazaAdapter implements WafAdapter {

    static final String FILE = "defenseloop.conf";

    /** 표지 요청. WAF가 읽은 규칙 파일의 해시와 이 헤더 값이 같으면 coraza-run.sh가 넣은 규칙이 418을 돌려준다. */
    static final String PROBE_HEADER = "X-DefenseLoop-Policy-Sha256";

    private static final int PROBE_MATCHED = 418;
    private static final String CONFIG_MAP = "/api/v1/namespaces/{namespace}/configmaps/{name}";
    private static final MediaType MERGE_PATCH = MediaType.valueOf("application/merge-patch+json");
    private static final JsonMapper JSON = JsonMapper.builder().build();

    private final String assetId;
    private final RestClient kubernetes;
    private final RestClient waf;
    private final String namespace;
    private final String configMap;

    /**
     * @param assetId 이 WAF의 자산 ID
     * @param kubernetes API 서버 주소와 실행기 토큰을 넣은 클라이언트
     * @param waf Coraza 주소를 넣은 클라이언트
     */
    public CorazaAdapter(String assetId, RestClient kubernetes, RestClient waf, String namespace, String configMap) {
        this.assetId = assetId;
        this.kubernetes = kubernetes;
        this.waf = waf;
        this.namespace = namespace;
        this.configMap = configMap;
    }

    @Override
    public String assetId() {
        return assetId;
    }

    @Override
    public PolicySnapshot read() {
        return snapshot(kubernetes
                .get()
                .uri(CONFIG_MAP, namespace, configMap)
                .retrieve()
                .body(String.class));
    }

    @Override
    public ChangeResult apply(PolicySnapshot base, RuleActionChange change) {
        if (!CorazaPolicy.canChange(change.ruleIds())) {
            return new ChangeResult.NotApplicable("동작을 바꿀 수 없는 규칙 번호가 있음");
        }
        Map<String, String> files = files(base);
        Optional<CorazaPolicy> current = CorazaPolicy.parse(files.getOrDefault(FILE, ""));
        if (current.isEmpty() || files.keySet().stream().anyMatch(name -> !name.equals(FILE))) {
            return new ChangeResult.NotApplicable("실행기가 쓰지 않은 내용이 정책에 있음");
        }
        String file = current.get().with(change).render();
        return write(file.isEmpty() ? null : file, base.lockToken()); // 모두 관측이면 파일을 지운다. 처음 상태와 같은 정책이 된다.
    }

    @Override
    public Propagation verify(PolicySnapshot applied) {
        if (!read().sha256().equals(applied.sha256())) {
            return Propagation.CHANGED;
        }
        String file = files(applied).getOrDefault(FILE, "");
        int status = waf.get()
                .uri("/")
                .header(PROBE_HEADER, Sha256.hex(file.getBytes(StandardCharsets.UTF_8)))
                .exchange((request, response) -> response.getStatusCode().value());
        return status == PROBE_MATCHED ? Propagation.ACTIVE : Propagation.PENDING;
    }

    @Override
    public ChangeResult rollback(PolicySnapshot applied, PolicySnapshot before) {
        PolicySnapshot current = read();
        if (current.sha256().equals(before.sha256())) {
            return new ChangeResult.Applied(current); // 앞서 되돌렸는데 응답을 받지 못하고 다시 부른 경우
        }
        if (!current.sha256().equals(applied.sha256())) {
            return new ChangeResult.Conflict();
        }
        return write(files(before).get(FILE), current.lockToken());
    }

    /** @param file null이면 규칙 파일을 지운다(merge patch에서 null은 삭제다) */
    private ChangeResult write(String file, String lockToken) {
        Map<String, Object> patch =
                Map.of("metadata", Map.of("resourceVersion", lockToken), "data", Collections.singletonMap(FILE, file));
        try {
            return new ChangeResult.Applied(snapshot(kubernetes
                    .patch()
                    .uri(CONFIG_MAP, namespace, configMap)
                    .contentType(MERGE_PATCH)
                    .body(JSON.writeValueAsBytes(patch))
                    .retrieve()
                    .body(String.class)));
        } catch (HttpClientErrorException.Conflict e) {
            return new ChangeResult.Conflict();
        }
    }

    private static PolicySnapshot snapshot(String configMapJson) {
        JsonNode configMap = JSON.readTree(configMapJson);
        JsonNode data = configMap.path("data");
        return new PolicySnapshot(
                data.isObject() ? data.toString() : "{}", // API 서버는 빈 data를 응답에 넣지 않는다.
                configMap.path("metadata").path("resourceVersion").asString());
    }

    private static Map<String, String> files(PolicySnapshot snapshot) {
        Map<String, String> files = new HashMap<>();
        JSON.readTree(snapshot.spec())
                .properties()
                .forEach(file -> files.put(file.getKey(), file.getValue().asString()));
        return files;
    }
}
