package io.github.gumwoo.defenseloop.response;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.springframework.core.io.Resource;
import org.springframework.stereotype.Component;
import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** 재검증에 보내는 요청. 저장소의 정상·위험 요청 세트(waf/requests/generated)를 빌드할 때 넣은 것이다. 사건의 요청이나 모델이 쓴 값은 보내지 않는다. */
@Component
class RequestSet {

    static final String TEST_ID_HEADER = "X-DefenseLoop-Test-Id";

    /**
     * @param id 세트 안의 시험 ID(attack-0001)
     * @param attack 막혀야 하는 요청이면 true, 정상 요청이면 false
     * @param body 본문이 없으면 null
     */
    record TestRequest(
            String id, boolean attack, String method, String uri, Map<String, String> headers, byte[] body) {}

    private static final JsonMapper JSON = JsonMapper.builder().build();

    private final String sha256;
    private final List<TestRequest> requests;

    RequestSet(ResponseConfiguration.Properties properties) {
        Resource manifest = properties.requestSet();
        List<TestRequest> all = new ArrayList<>();
        try {
            byte[] bytes = manifest.getContentAsByteArray();
            sha256 = sha256(bytes);
            for (JsonNode set : JSON.readTree(bytes).path("sets")) {
                String file = set.path("file").asString();
                byte[] content = manifest.createRelative(file).getContentAsByteArray();
                // 그래야 manifest의 해시 하나가 보낸 요청 전체를 가리킨다.
                if (!sha256(content).equals(set.path("sha256").asString())) {
                    throw new IllegalStateException("request set file is not the one in the manifest: " + file);
                }
                all.addAll(read(file, content, isAttack(set.path("label").asString())));
            }
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        requests = List.copyOf(all);
        // 어느 한쪽이 없으면 정상 요청이 막혔는지나 공격을 막는지를 볼 수 없다.
        if (requests.stream().map(TestRequest::attack).distinct().count() != 2) {
            throw new IllegalStateException("request set needs both benign and attack requests: " + manifest);
        }
    }

    String sha256() {
        return sha256;
    }

    List<TestRequest> requests() {
        return requests;
    }

    private static boolean isAttack(String label) {
        return switch (label) {
            case "attack" -> true;
            case "benign" -> false;
            default -> throw new IllegalStateException("unknown label of a request set: " + label);
        };
    }

    private static List<TestRequest> read(String file, byte[] content, boolean attack) {
        List<TestRequest> requests = new ArrayList<>();
        Map<?, ?> document = new Yaml(new SafeConstructor(new LoaderOptions())).load(new ByteArrayInputStream(content));
        for (Object test : (List<?>) document.get("tests")) {
            Map<?, ?> stage = (Map<?, ?>) ((List<?>) ((Map<?, ?>) test).get("stages")).getFirst();
            Map<?, ?> input = (Map<?, ?>) stage.get("input");
            Map<String, String> headers = new LinkedHashMap<>();
            ((Map<?, ?>) input.get("headers"))
                    .forEach((name, value) -> headers.put((String) name, String.valueOf(value)));
            String id = headers.get(TEST_ID_HEADER);
            if (id == null) {
                throw new IllegalStateException("request without a test ID in " + file);
            }
            String body = (String) input.get("data");
            requests.add(new TestRequest(
                    id,
                    attack,
                    (String) input.get("method"),
                    (String) input.get("uri"),
                    headers,
                    body == null ? null : body.getBytes(StandardCharsets.UTF_8)));
        }
        return requests;
    }

    private static String sha256(byte[] bytes) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e); // 모든 Java 구현에 있어야 하는 알고리즘이다.
        }
    }
}
