package io.github.gumwoo.defenseloop.execution;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import io.github.gumwoo.defenseloop.FakeProbes;
import io.github.gumwoo.defenseloop.LoopbackServer;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.UUID;
import java.util.function.Consumer;
import org.springframework.web.client.RestClient;
import org.yaml.snakeyaml.Yaml;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

/**
 * shop 네임스페이스의 NetworkPolicy만 있는 Kubernetes API 서버 흉내. 처음에는 deploy/base/shop의 정책이 들어 있다. 조회와, spec.ingress를 바꾸는 merge
 * patch만 받는다.
 *
 * <p>프로브를 이어 두면({@link #drives}) 정책이 여는 통신만 연결된다.
 */
public final class NetworkPolicyApi implements AutoCloseable {

    public static final String PATH = "/apis/networking.k8s.io/v1/namespaces/shop/networkpolicies/";

    private static final Path MANIFEST = Path.of("../../deploy/base/shop/network-policies.yaml");
    private static final JsonMapper JSON = JsonMapper.builder().build();

    private final HttpServer server = LoopbackServer.start(this::handle);
    private final Map<String, ObjectNode> policies = new TreeMap<>();
    private final Map<String, String> networkRoles = new LinkedHashMap<>();
    private FakeProbes probes;
    private int writes;
    private int dryRuns;
    private int readFailure;
    private int patchFailure;
    private int lostAnswers;
    private Consumer<ObjectNode> admission = policy -> {};

    public NetworkPolicyApi() {
        reset();
    }

    public synchronized void reset() {
        policies.clear();
        try {
            for (Object document : new Yaml().loadAll(Files.readString(MANIFEST))) {
                ObjectNode policy = JSON.valueToTree(document);
                ((ObjectNode) policy.path("metadata"))
                        .put("uid", UUID.randomUUID().toString())
                        .put("resourceVersion", "1");
                policies.put(policy.at("/metadata/name").asString(), policy);
            }
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        networkRoles.clear();
        writes = 0;
        dryRuns = 0;
        readFailure = 0;
        patchFailure = 0;
        lostAnswers = 0;
        admission = policy -> {};
        connectAsThePoliciesAllow();
    }

    public RestClient client() {
        return RestClient.create("http://localhost:" + server.getAddress().getPort());
    }

    /** 이 뒤로 프로브는 정책이 바뀔 때마다 그 정책이 여는 대로 답한다. */
    public synchronized void drives(FakeProbes connected) {
        probes = connected;
        connectAsThePoliciesAllow();
    }

    /** 서비스의 Pod에 붙은 network-role 라벨이 서비스 이름과 어긋난다. */
    public synchronized void relabel(String service, String networkRole) {
        networkRoles.put(service, networkRole);
        connectAsThePoliciesAllow();
    }

    /** 실행기가 아닌 누군가가 정책을 고친다. */
    public synchronized void changeOutside(String policy, Consumer<ObjectNode> change) {
        change.accept(policies.get(policy));
        touch(policies.get(policy));
    }

    /** 실행기가 아닌 누군가가 들어오는 규칙을 고친다. */
    public void changeIngress(String policy, String ingress) {
        changeOutside(policy, it -> ((ObjectNode) it.path("spec")).set("ingress", JSON.readTree(ingress)));
    }

    public synchronized JsonNode ingress(String policy) {
        return policies.get(policy).at("/spec/ingress").deepCopy();
    }

    /** 저장한 patch의 수. 저장하지 않는 dry-run은 따로 센다. */
    public synchronized int writes() {
        return writes;
    }

    public synchronized int dryRuns() {
        return dryRuns;
    }

    /** 앞으로 오는 조회에 이 상태 코드로 답한다. 0이면 제대로 답한다. */
    public synchronized void failReadWith(int status) {
        readFailure = status;
    }

    /** 앞으로 오는 patch를 이 상태 코드로 거절한다. */
    public synchronized void failPatchWith(int status) {
        patchFailure = status;
    }

    /** 다음 patch 하나는 저장하고 500으로 답한다. */
    public synchronized void loseNextAnswer() {
        lostAnswers = 1;
    }

    /** 앞으로 오는 patch는 저장하기 전에 이렇게 더 고친다(mutating admission). */
    public synchronized void mutateOnWrite(Consumer<ObjectNode> change) {
        admission = change;
    }

    private void touch(ObjectNode policy) {
        ObjectNode metadata = (ObjectNode) policy.path("metadata");
        int version = Integer.parseInt(metadata.path("resourceVersion").asString()) + 1;
        metadata.put("resourceVersion", String.valueOf(version)).put("generation", version);
        connectAsThePoliciesAllow();
    }

    private void connectAsThePoliciesAllow() {
        if (probes == null) {
            return;
        }
        connect("web", "orders:8080", "orders-ingress");
        connect("ledger", "orders:8080", "orders-ingress");
        connect("orders", "ledger:5432", "ledger-ingress");
        connect("web", "ledger:5432", "ledger-ingress");
    }

    private void connect(String source, String target, String policy) {
        String label = networkRoles.getOrDefault(source, source);
        boolean open = policies.get(policy)
                .at("/spec/ingress")
                .valueStream()
                .flatMap(rule -> rule.path("from").valueStream())
                .map(from -> from.path("podSelector").path("matchLabels"))
                .anyMatch(labels -> labels.isEmpty()
                        || labels.path("network-role").asString("").equals(label));
        probes.answer(source, target, open ? FakeProbes.OPEN : FakeProbes.TIMED_OUT);
    }

    private synchronized void handle(HttpExchange exchange) throws IOException {
        try (exchange) {
            String path = exchange.getRequestURI().getPath();
            ObjectNode policy = path.startsWith(PATH) ? policies.get(path.substring(PATH.length())) : null;
            if (policy == null) {
                answer(exchange, 404, null);
            } else if (exchange.getRequestMethod().equals("GET")) {
                answer(exchange, readFailure == 0 ? 200 : readFailure, policy);
            } else if (patchFailure != 0) {
                answer(exchange, patchFailure, policy); // 거절한 답에는 정책의 값이 들어 있을 수 있다.
            } else {
                patch(exchange, policy);
            }
        }
    }

    private void patch(HttpExchange exchange, ObjectNode policy) throws IOException {
        JsonNode patch = JSON.readTree(exchange.getRequestBody());
        boolean known = "application/merge-patch+json"
                        .equals(exchange.getRequestHeaders().getFirst("Content-Type"))
                && patch.propertyNames().equals(Set.of("metadata", "spec"))
                && patch.path("metadata").size() == 1
                && patch.path("spec").size() == 1
                && patch.at("/spec/ingress").isArray();
        if (!known) {
            answer(exchange, 400, null);
        } else if (!patch.at("/metadata/resourceVersion").equals(policy.at("/metadata/resourceVersion"))) {
            answer(exchange, 409, null);
        } else {
            boolean dryRun = "dryRun=All".equals(exchange.getRequestURI().getQuery());
            ObjectNode changed = dryRun ? policy.deepCopy() : policy;
            ((ObjectNode) changed.path("spec")).set("ingress", patch.at("/spec/ingress"));
            admission.accept(changed);
            if (dryRun) {
                dryRuns++;
            } else {
                writes++;
                touch(changed);
            }
            answer(exchange, !dryRun && lostAnswers-- > 0 ? 500 : 200, changed);
        }
    }

    private static void answer(HttpExchange exchange, int status, JsonNode body) throws IOException {
        byte[] json = body == null ? new byte[0] : JSON.writeValueAsBytes(body);
        exchange.getResponseHeaders().add("Content-Type", "application/json");
        exchange.sendResponseHeaders(status, json.length == 0 ? -1 : json.length);
        exchange.getResponseBody().write(json);
    }

    @Override
    public void close() {
        server.stop(0);
    }
}
