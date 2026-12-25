package io.github.gumwoo.defenseloop.connectivity;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.gumwoo.defenseloop.connectivity.NetworkMatrix.Connection;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import java.util.stream.StreamSupport;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.yaml.snakeyaml.Yaml;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** deploy/base/shop이 매트릭스와 맞는지 본다. 어긋나면 처음부터 위반이 있거나, 시험하지 못하는 통신이 생긴다. */
class ShopManifestTest {

    private static final Path SHOP = Path.of("../../deploy/base/shop");
    private static final JsonMapper JSON = JsonMapper.builder().build();

    private final List<Connection> matrix = NetworkMatrixTest.shipped().connections();

    @ParameterizedTest
    @ValueSource(strings = {"orders", "ledger"})
    void policyAllowsExactlyTheSourcesInTheMatrix(String destination) throws IOException {
        JsonNode policy = find("network-policies.yaml", "NetworkPolicy", destination + "-ingress");
        List<Connection> allowed = matrix.stream()
                .filter(it -> it.destination().equals(destination) && it.allowed())
                .toList();

        assertThat(policy.at("/spec/podSelector/matchLabels"))
                .isEqualTo(JSON.readTree("{\"app\": \"%s\"}".formatted(destination)));
        assertThat(policy.at("/spec/ingress")).hasSize(1);
        assertThat(policy.at("/spec/ingress/0/from").valueStream().map(JsonNode::toString))
                .containsExactlyInAnyOrderElementsOf(allowed.stream()
                        .map(it ->
                                "{\"podSelector\":{\"matchLabels\":{\"network-role\":\"%s\"}}}".formatted(it.source()))
                        .toList());
        assertThat(policy.at("/spec/ingress/0/ports").toString())
                .isEqualTo("[{\"protocol\":\"TCP\",\"port\":%d}]"
                        .formatted(allowed.getFirst().port()));
    }

    /** 다른 정책이 하나라도 더 열면 매트릭스와 어긋난다. NetworkPolicy는 허용이 더해지기만 한다. */
    @Test
    void nothingElseOpensAServicePort() throws IOException {
        assertThat(documents(SHOP.resolve("network-policies.yaml")))
                .extracting(it -> it.at("/metadata/name").asString())
                .containsExactly("default-deny-ingress", "orders-ingress", "ledger-ingress", "probe-control");
        assertThat(find("network-policies.yaml", "NetworkPolicy", "default-deny-ingress")
                        .at("/spec")
                        .toString())
                .isEqualTo("{\"podSelector\":{},\"policyTypes\":[\"Ingress\"]}");
        // 프로브에 시험을 시킬 수 있는 것은 로그 수집기와 네트워크 정책 실행기뿐이다.
        assertThat(find("network-policies.yaml", "NetworkPolicy", "probe-control")
                        .at("/spec"))
                .isEqualTo(JSON.readTree("""
                        {"podSelector": {}, "policyTypes": ["Ingress"], "ingress": [{
                          "from": [{
                            "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "defenseloop"}},
                            "podSelector": {"matchExpressions": [{
                              "key": "app", "operator": "In", "values": ["log-collector", "network-policy-executor"]
                            }]}
                          }],
                          "ports": [{"protocol": "TCP", "port": 9090}]
                        }]}"""));
    }

    @ParameterizedTest
    @ValueSource(strings = {"web", "orders", "ledger"})
    void probeListensAndConnectsAsTheMatrixSays(String service) throws IOException {
        JsonNode pod = find("services.yaml", "Deployment", service).at("/spec/template");
        List<Integer> listens = matrix.stream()
                .filter(it -> it.destination().equals(service))
                .map(Connection::port)
                .distinct()
                .toList();

        assertThat(pod.at("/metadata/labels").toString())
                .isEqualTo("{\"app\":\"%s\",\"network-role\":\"%s\"}".formatted(service, service));
        assertThat(pod.at("/spec/containers/0/args").valueStream().map(JsonNode::asString))
                .containsExactlyInAnyOrderElementsOf(Stream.concat(
                                listens.stream().map(port -> "--listen=" + port),
                                matrix.stream()
                                        .filter(it -> it.source().equals(service))
                                        .map(it -> "--target=" + it.destination() + ":" + it.port()))
                        .toList());
        // EKS의 네트워크 정책은 Service 포트와 컨테이너 포트가 같아야 한다.
        List<Integer> ports = Stream.concat(Stream.of(9090), listens.stream()).toList();
        Map<String, Integer> named = pod.at("/spec/containers/0/ports")
                .valueStream()
                .collect(Collectors.toMap(
                        it -> it.path("name").asString(),
                        it -> it.path("containerPort").asInt()));
        assertThat(named.values()).containsExactlyInAnyOrderElementsOf(ports);
        JsonNode spec = find("services.yaml", "Service", service).at("/spec");
        assertThat(spec.path("selector")).isEqualTo(JSON.readTree("{\"app\": \"%s\"}".formatted(service)));
        assertThat(spec.path("ports").valueStream().map(it -> it.path("port").asInt()))
                .containsExactlyInAnyOrderElementsOf(ports);
        assertThat(spec.path("ports").valueStream())
                .allSatisfy(it -> assertThat(named.get(it.path("targetPort").asString()))
                        .isEqualTo(it.path("port").asInt()));
    }

    /** 승인 정책의 식은 여기서 돌려 볼 수 없다. 거절해야 할 요청을 거절하는지는 클러스터에서 본다. */
    @Test
    void executorMayEditOnlyThePoliciesOfTheMatrix() throws IOException {
        Path permissions = SHOP.resolveSibling("network-policy-executor").resolve("permissions.yaml");
        JsonNode role = find(permissions, "Role", "ingress-policy-editor");
        assertThat(role.at("/metadata/namespace").asString()).isEqualTo("shop");
        assertThat(role.at("/rules")).hasSize(1);
        assertThat(role.at("/rules/0/resourceNames").valueStream().map(JsonNode::asString))
                .containsExactlyInAnyOrderElementsOf(matrix.stream()
                        .map(it -> it.destination() + "-ingress")
                        .distinct()
                        .toList());
        assertThat(role.at("/rules/0/verbs").toString()).isEqualTo("[\"get\",\"patch\"]");

        // 권한을 받는 계정과 승인 정책이 보는 계정이 같아야 한다. 다르면 승인 정책이 아무것도 막지 않는다.
        JsonNode account = find(permissions, "RoleBinding", "network-policy-executor-ingress-policy")
                .at("/subjects/0");
        JsonNode admission = find(permissions, "ValidatingAdmissionPolicy", "defenseloop-network-policy-executor");
        assertThat(admission.at("/spec/matchConditions/0/expression").asString())
                .isEqualTo("request.userInfo.username == 'system:serviceaccount:%s:%s'"
                        .formatted(
                                account.path("namespace").asString(),
                                account.path("name").asString()));
        assertThat(find(permissions, "ValidatingAdmissionPolicyBinding", "defenseloop-network-policy-executor")
                        .path("spec"))
                .isEqualTo(JSON.readTree("""
                        {"policyName": "defenseloop-network-policy-executor", "validationActions": ["Deny"]}"""));
        // 라벨이 없으면 승인 정책이 실행기의 수정을 모두 거절한다.
        assertThat(find(SHOP.resolve("namespace.yaml"), "Namespace", "shop").at("/metadata/labels"))
                .isEqualTo(JSON.readTree("{\"defenseloop.io/network-policy-response\": \"enabled\"}"));
        assertThat(admission.at("/spec/validations/1/expression").asString())
                .contains("labels['defenseloop.io/network-policy-response']")
                .endsWith("== 'enabled'");
    }

    private static JsonNode find(String file, String kind, String name) throws IOException {
        return find(SHOP.resolve(file), kind, name);
    }

    private static JsonNode find(Path file, String kind, String name) throws IOException {
        return documents(file).stream()
                .filter(it -> it.path("kind").asString().equals(kind)
                        && it.at("/metadata/name").asString().equals(name))
                .findFirst()
                .orElseThrow();
    }

    private static List<JsonNode> documents(Path file) throws IOException {
        Iterable<Object> documents = new Yaml().loadAll(Files.readString(file));
        return StreamSupport.stream(documents.spliterator(), false)
                .map(it -> (JsonNode) JSON.valueToTree(it))
                .toList();
    }
}
