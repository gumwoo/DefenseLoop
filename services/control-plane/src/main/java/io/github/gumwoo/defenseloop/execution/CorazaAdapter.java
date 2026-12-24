package io.github.gumwoo.defenseloop.execution;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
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

    private static final String CONFIG_MAP = "/api/v1/namespaces/{namespace}/configmaps/{name}";
    private static final MediaType MERGE_PATCH = MediaType.valueOf("application/merge-patch+json");
    private static final JsonMapper JSON = JsonMapper.builder().build();

    private final String assetId;
    private final RestClient kubernetes;
    private final RestClient waf;
    private final URI entryUrl;
    private final String namespace;
    private final String configMap;

    /**
     * @param assetId 이 WAF의 자산 ID
     * @param kubernetes API 서버 주소와 실행기 토큰을 넣은 클라이언트
     * @param waf 표지 요청을 보낼 클라이언트
     * @param entryUrl Coraza 주소
     */
    public CorazaAdapter(
            String assetId, RestClient kubernetes, RestClient waf, URI entryUrl, String namespace, String configMap) {
        this.assetId = assetId;
        this.kubernetes = kubernetes;
        this.waf = waf;
        this.entryUrl = entryUrl;
        this.namespace = namespace;
        this.configMap = configMap;
    }

    @Override
    public String assetId() {
        return assetId;
    }

    @Override
    public URI entryUrl() {
        return entryUrl;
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
    public Optional<Set<String>> blockedRules(PolicySnapshot policy) {
        return parse(policy).map(CorazaPolicy::blockedRuleIds);
    }

    @Override
    public boolean canChange(PolicySnapshot policy, String ruleId) {
        return CorazaPolicy.canChange(Set.of(ruleId));
    }

    @Override
    public Preview preview(PolicySnapshot base, RuleActionChange change) {
        return Preview.of(obstacle(base, change), () -> JSON.writeValueAsString(changed(base, change)));
    }

    @Override
    public ChangeResult apply(PolicySnapshot base, RuleActionChange change) {
        return obstacle(base, change)
                .<ChangeResult>map(ChangeResult.NotApplicable::new)
                .orElseGet(() -> write(changed(base, change).get(FILE), base.lockToken()));
    }

    private static Optional<String> obstacle(PolicySnapshot base, RuleActionChange change) {
        if (!CorazaPolicy.canChange(change.ruleIds())) {
            return Optional.of("동작을 바꿀 수 없는 규칙 번호가 있음");
        }
        return parse(base).isEmpty() ? Optional.of("실행기가 쓰지 않은 내용이 정책에 있음") : Optional.empty();
    }

    /** 바꾼 뒤의 파일. 모두 관측이면 파일이 없다. 처음 상태와 같은 정책이 된다. */
    private static Map<String, String> changed(PolicySnapshot base, RuleActionChange change) {
        String file = parse(base).orElseThrow().with(change).render();
        return file.isEmpty() ? Map.of() : Map.of(FILE, file);
    }

    @Override
    public Propagation verify(PolicySnapshot applied) {
        if (!read().sha256().equals(applied.sha256())) {
            return Propagation.CHANGED;
        }
        // 표지는 WAF가 읽은 규칙 파일의 해시다. coraza-run.sh가 그 해시로 표지 규칙을 만든다.
        String marker = Sha256.hex(files(applied).getOrDefault(FILE, "").getBytes(StandardCharsets.UTF_8));
        return PolicyProbe.matches(waf, entryUrl, marker) ? Propagation.ACTIVE : Propagation.PENDING;
    }

    @Override
    public ChangeResult rollback(PolicySnapshot applied, PolicySnapshot before) {
        PolicySnapshot current = read();
        return Rollback.decide(
                current, applied, before, () -> write(files(before).get(FILE), current.lockToken()));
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

    /** @return 어댑터가 쓴 규칙 파일이 아니거나 다른 파일이 함께 있으면 빈 값 */
    private static Optional<CorazaPolicy> parse(PolicySnapshot policy) {
        Map<String, String> files = files(policy);
        return files.keySet().stream().allMatch(FILE::equals)
                ? CorazaPolicy.parse(files.getOrDefault(FILE, ""))
                : Optional.empty();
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
