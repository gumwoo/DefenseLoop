package io.github.gumwoo.defenseloop.execution;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;
import org.springframework.http.MediaType;
import org.springframework.web.client.HttpClientErrorException;
import org.springframework.web.client.RestClient;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

/**
 * 네임스페이스 하나의 NetworkPolicy. 있는 정책의 들어오는 규칙(spec.ingress)만 고치고, 만들거나 지우지 않는다. 규칙은 docs/design/network-policy-response.md를
 * 따른다.
 *
 * <p>스냅샷에는 이름, uid, 라벨, spec을 담는다. 클러스터를 다시 만들면 내용이 같아도 uid가 달라 다른 정책으로 본다. lockToken은 resourceVersion이다.
 */
public final class NetworkPolicyAdapter {

    private static final String POLICY = "/apis/networking.k8s.io/v1/namespaces/{namespace}/networkpolicies/{name}";
    private static final String DRY_RUN = "?dryRun=All";
    private static final String SOURCE_LABEL = "network-role";
    private static final MediaType MERGE_PATCH = MediaType.valueOf("application/merge-patch+json");
    private static final JsonMapper JSON = JsonMapper.builder().build();

    private final String assetId;
    private final RestClient kubernetes;
    private final String namespace;

    /**
     * @param assetId 이 네임스페이스의 자산 ID
     * @param kubernetes API 서버 주소와 실행기 토큰을 넣은 클라이언트
     */
    public NetworkPolicyAdapter(String assetId, RestClient kubernetes, String namespace) {
        this.assetId = assetId;
        this.kubernetes = kubernetes;
        this.namespace = namespace;
    }

    public String assetId() {
        return assetId;
    }

    public PolicySnapshot read(String policy) {
        return snapshot(
                kubernetes.get().uri(POLICY, namespace, policy).retrieve().body(String.class));
    }

    /** 정책이 허용하는 출발지. network-role 라벨 하나로 고른 것은 그 값만, 다른 것은 셀렉터를, 네임스페이스 전체는 *를 적는다. */
    public List<String> sources(PolicySnapshot policy) {
        return rules(policy)
                .valueStream()
                .flatMap(rule -> rule.path("from").valueStream())
                .map(from -> describe(from.path("podSelector")))
                .distinct()
                .sorted()
                .toList();
    }

    public Preview preview(PolicySnapshot base, IngressChange change) {
        return Preview.of(obstacle(base, change), () -> changed(base, change));
    }

    /**
     * 저장하지 않고 적용해 본다(dry-run). 권한과 승인 제어까지 실제로 쓸 때와 같게 검사한다.
     *
     * @param change {@link #preview}에서 적용할 수 있다고 한 것
     * @return 적용할 수 없는 이유. 예외는 적용할 수 있는지 알아내지 못했다는 뜻이다
     */
    public Optional<String> tryOut(PolicySnapshot base, IngressChange change) {
        return switch (write(POLICY + DRY_RUN, change.policy(), ingress(change), base.lockToken())) {
            case ChangeResult.Applied accepted ->
                accepted.current().sha256().equals(PolicySnapshot.sha256(changed(base, change)))
                        ? Optional.empty()
                        : Optional.of("API 서버가 저장할 정책이 정한 것과 다름");
            case ChangeResult.Conflict conflict -> Optional.of("정하는 사이 다른 쪽이 정책을 바꿈");
            case ChangeResult.NotApplicable refused -> Optional.of(refused.reason());
        };
    }

    public ChangeResult apply(PolicySnapshot base, IngressChange change) {
        return obstacle(base, change)
                .<ChangeResult>map(ChangeResult.NotApplicable::new)
                .orElseGet(() -> write(POLICY, change.policy(), ingress(change), base.lockToken()));
    }

    public ChangeResult rollback(PolicySnapshot applied, PolicySnapshot before) {
        String name = JSON.readTree(before.spec()).path("name").asString();
        PolicySnapshot current = read(name);
        return Rollback.decide(current, applied, before, () -> write(POLICY, name, rules(before), current.lockToken()));
    }

    /**
     * 다루는 모양이 아니면 그 이유. 지키는 대상까지 보는 것은, 그것이 다르면 이 정책을 고칠 때 다른 서비스의 통신이 바뀌기 때문이다.
     *
     * <p>deploy/base/network-policy-executor의 승인 정책도 들어오는 규칙의 모양을 같은 기준으로 본다.
     */
    private Optional<String> obstacle(PolicySnapshot base, IngressChange change) {
        JsonNode spec = JSON.readTree(base.spec()).path("spec");
        JsonNode rules = spec.path("ingress");
        boolean known = spec.path("podSelector").equals(labels("app", change.destination()))
                && spec.path("policyTypes").equals(JSON.valueToTree(List.of("Ingress")))
                && !rules.isEmpty()
                && rules.valueStream().allMatch(rule -> opensOnly(rule, change.port()));
        if (!known) {
            return Optional.of("정책이 다루는 모양이 아님");
        }
        return Set.copyOf(sources(base)).equals(change.sources())
                ? Optional.of("정책은 이미 허용한 출발지만 열고 있음. 다른 정책이 연 것인지 확인 필요")
                : Optional.empty();
    }

    /** 같은 네임스페이스의 Pod에게 이 포트 하나만 여는 규칙인지. from이나 ports가 없으면 모두 연다는 뜻이다. */
    private static boolean opensOnly(JsonNode rule, int port) {
        JsonNode from = rule.path("from");
        return !from.isEmpty()
                && from.valueStream().allMatch(it -> it.size() == 1 && it.has("podSelector"))
                && rule.path("ports").equals(ports(port));
    }

    private static JsonNode ingress(IngressChange change) {
        List<JsonNode> from = change.sources().stream()
                .sorted()
                .map(source -> (JsonNode) JSON.valueToTree(Map.of("podSelector", labels(SOURCE_LABEL, source))))
                .toList();
        return JSON.valueToTree(List.of(Map.of("from", from, "ports", ports(change.port()))));
    }

    private static JsonNode ports(int port) {
        return JSON.valueToTree(List.of(Map.of("protocol", "TCP", "port", port)));
    }

    private static JsonNode labels(String name, String value) {
        return JSON.valueToTree(Map.of("matchLabels", Map.of(name, value)));
    }

    private static String describe(JsonNode selector) {
        List<String> parts = new ArrayList<>();
        selector.path("matchLabels")
                .properties()
                .forEach(label ->
                        parts.add(label.getKey() + "=" + label.getValue().asString()));
        selector.path("matchExpressions").valueStream().forEach(expression -> {
            String values = expression
                    .path("values")
                    .valueStream()
                    .map(JsonNode::asString)
                    .collect(Collectors.joining(","));
            parts.add(expression.path("key").asString() + " "
                    + expression.path("operator").asString() + (values.isEmpty() ? "" : " (" + values + ")"));
        });
        if (parts.isEmpty()) {
            return "*";
        }
        String own = SOURCE_LABEL + "=";
        return parts.size() == 1 && parts.getFirst().startsWith(own)
                ? parts.getFirst().substring(own.length())
                : String.join(", ", parts);
    }

    private static JsonNode rules(PolicySnapshot policy) {
        return JSON.readTree(policy.spec()).path("spec").path("ingress");
    }

    private static String changed(PolicySnapshot base, IngressChange change) {
        ObjectNode policy = (ObjectNode) JSON.readTree(base.spec());
        ((ObjectNode) policy.path("spec")).set("ingress", ingress(change));
        return policy.toString();
    }

    private ChangeResult write(String uri, String policy, JsonNode ingress, String lockToken) {
        Map<String, Object> patch =
                Map.of("metadata", Map.of("resourceVersion", lockToken), "spec", Map.of("ingress", ingress));
        try {
            return new ChangeResult.Applied(snapshot(kubernetes
                    .patch()
                    .uri(uri, namespace, policy)
                    .contentType(MERGE_PATCH)
                    .body(JSON.writeValueAsBytes(patch))
                    .retrieve()
                    .body(String.class)));
        } catch (HttpClientErrorException.Conflict e) {
            return new ChangeResult.Conflict();
        } catch (HttpClientErrorException.TooManyRequests | HttpClientErrorException.Unauthorized e) {
            // API 서버가 바쁘거나 토큰이 바뀌는 사이일 수 있다. 끊긴 통신을 되돌리다 이것 한 번에 그만두지 않게 다음 시도에 맡긴다.
            throw e;
        } catch (HttpClientErrorException e) {
            // 권한이나 승인 정책에 걸렸다. 4xx는 저장하기 전에 거절한 것이라 정책은 그대로다. 답에는 정책의 값이 들어 있을 수 있어 옮기지 않는다.
            return new ChangeResult.NotApplicable(
                    "API 서버가 요청을 거절함(HTTP " + e.getStatusCode().value() + ")");
        }
    }

    private static PolicySnapshot snapshot(String json) {
        JsonNode policy = JSON.readTree(json);
        JsonNode metadata = policy.path("metadata");
        ObjectNode kept = JSON.createObjectNode();
        kept.set("name", metadata.path("name"));
        kept.set("uid", metadata.path("uid"));
        // API 서버는 빈 라벨을 응답에 넣지 않는다.
        kept.set("labels", metadata.path("labels").isObject() ? metadata.path("labels") : JSON.createObjectNode());
        kept.set("spec", policy.path("spec"));
        return new PolicySnapshot(
                kept.toString(), metadata.path("resourceVersion").asString());
    }
}
