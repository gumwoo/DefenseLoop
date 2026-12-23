package io.github.gumwoo.defenseloop.execution;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import io.github.gumwoo.defenseloop.LoopbackServer;
import io.github.gumwoo.defenseloop.aws.AwsJsonApi;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.net.URI;
import java.util.List;
import java.util.Set;
import java.util.function.Consumer;
import software.amazon.awssdk.auth.credentials.AwsBasicCredentials;
import software.amazon.awssdk.auth.credentials.StaticCredentialsProvider;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

/**
 * Web ACL 하나를 가진 WAFV2 API 흉내. 필드와 오류는 AWS의 서비스 모델(AWS CLI에 든 wafv2 service-2.json)을 따른다. UpdateWebACL은 보내지 않은 설정을 지운다.
 */
final class WebAclApi implements AutoCloseable {

    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final Set<String> REQUIRED =
            Set.of("Name", "Scope", "Id", "DefaultAction", "VisibilityConfig", "LockToken");
    private static final Set<String> READ_ONLY = Set.of(
            "ARN",
            "Capacity",
            "ManagedByFirewallManager",
            "PreProcessFirewallManagerRuleGroups",
            "PostProcessFirewallManagerRuleGroups",
            "RetrofittedByFirewallManager",
            "LabelNamespace");

    private final HttpServer server = LoopbackServer.start(this::handle);
    private ObjectNode webAcl = initial();
    private int version = 1;
    private int updates;
    private int failStatus;
    private String failCode;
    private String failReadCode;

    static ObjectNode initial() {
        try (InputStream in = WebAclApi.class.getResourceAsStream("/aws-web-acl.json")) {
            return JSON.readTree(in).asObject();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    AwsJsonApi client() {
        return new AwsJsonApi(
                URI.create("http://localhost:" + server.getAddress().getPort() + "/"),
                "wafv2",
                "AWSWAF_20190729",
                "ap-northeast-2",
                StaticCredentialsProvider.create(AwsBasicCredentials.create("AKIDEXAMPLE", "secret")));
    }

    /** 실행기가 아닌 누군가가 콘솔에서 바꾼다. */
    synchronized void changeOutside(Consumer<ObjectNode> change) {
        change.accept(webAcl);
        version++;
    }

    /** 다음부터 오는 UpdateWebACL을 이 오류로 거절한다. */
    synchronized void failUpdatesWith(int status, String code) {
        failStatus = status;
        failCode = code;
    }

    /** 다음부터 오는 GetWebACL을 이 오류로 거절한다. */
    synchronized void refuseReadsWith(String code) {
        failReadCode = code;
    }

    synchronized ObjectNode webAcl() {
        return webAcl.deepCopy();
    }

    synchronized int updates() {
        return updates;
    }

    private synchronized void handle(HttpExchange exchange) throws IOException {
        try (exchange) {
            ObjectNode request = JSON.readTree(exchange.getRequestBody()).asObject();
            boolean known = request.path("Name").equals(webAcl.path("Name"))
                    && request.path("Id").equals(webAcl.path("Id"))
                    && request.path("Scope").asString("").equals("REGIONAL");
            if (!known) {
                answer(exchange, 400, JSON.createObjectNode().put("__type", "WAFNonexistentItemException"));
                return;
            }
            switch (exchange.getRequestHeaders().getFirst("X-Amz-Target")) {
                case "AWSWAF_20190729.GetWebACL" -> {
                    if (failReadCode != null) {
                        answer(exchange, 400, JSON.createObjectNode().put("__type", failReadCode));
                        return;
                    }
                    ObjectNode body = JSON.createObjectNode().put("LockToken", "token-" + version);
                    body.set("WebACL", webAcl);
                    answer(exchange, 200, body);
                }
                case "AWSWAF_20190729.UpdateWebACL" -> update(exchange, request);
                default -> answer(exchange, 400, JSON.createObjectNode().put("__type", "UnknownOperationException"));
            }
        }
    }

    private void update(HttpExchange exchange, ObjectNode request) throws IOException {
        updates++;
        String error = failCode;
        if (error == null && !request.propertyNames().containsAll(REQUIRED)
                || request.has("Description")
                        && request.path("Description").asString().isEmpty()
                || request.propertyNames().stream().anyMatch(READ_ONLY::contains)) {
            error = "WAFInvalidParameterException";
        } else if (error == null && !request.path("LockToken").asString().equals("token-" + version)) {
            error = "WAFOptimisticLockException";
        }
        if (error != null) {
            answer(
                    exchange,
                    failStatus == 0 ? 400 : failStatus,
                    JSON.createObjectNode().put("__type", error));
            return;
        }
        ObjectNode replaced = request.deepCopy();
        replaced.remove(List.of("Scope", "LockToken"));
        READ_ONLY.forEach(field -> replaced.set(field, webAcl.get(field)));
        if (!replaced.has("Description")) {
            replaced.put("Description", "");
        }
        webAcl = replaced;
        version++;
        answer(exchange, 200, JSON.createObjectNode().put("NextLockToken", "token-" + version));
    }

    private static void answer(HttpExchange exchange, int status, ObjectNode body) throws IOException {
        byte[] json = JSON.writeValueAsBytes(body);
        exchange.sendResponseHeaders(status, json.length);
        exchange.getResponseBody().write(json);
    }

    @Override
    public void close() {
        server.stop(0);
    }
}
