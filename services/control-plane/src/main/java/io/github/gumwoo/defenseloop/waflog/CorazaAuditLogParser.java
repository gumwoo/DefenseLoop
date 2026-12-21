package io.github.gumwoo.defenseloop.waflog;

import io.github.gumwoo.defenseloop.waflog.WafEvent.MatchedRule;
import io.github.gumwoo.defenseloop.waflog.WafEvent.RequestSummary;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Pattern;
import tools.jackson.databind.JsonNode;

/**
 * coraza-crs 이미지의 JSON 감사 로그 한 줄을 이벤트로 바꾼다.
 *
 * <p>감사 로그 부분 K(걸린 규칙)가 있어야 규칙 ID를 읽을 수 있다. 로컬 배포는 {@code CORAZA_AUDIT_LOG_PARTS=ABFHKZ}로 둔다.
 */
final class CorazaAuditLogParser {

    /**
     * 차단 동작을 낸 규칙의 메시지는 이렇게 시작한다. 감사 로그에 차단 규칙을 가리는 구조화된 필드가 없어 메시지 앞부분으로 가린다. 메시지 뒤쪽에는 요청 URI 같은
     * 공격자 문자열이 들어가므로 앞부분에 고정해 비교한다.
     */
    private static final Pattern ACCESS_DENIED = Pattern.compile("\\[client \"[^\"]*\"] Coraza: Access denied");

    /** 감사 로그 줄이면 이벤트를, 감사 로그가 아닌 줄(Caddy 로그, 시작 메시지)이면 빈 값을 돌려준다. */
    Optional<WafEvent> parse(String line) {
        String trimmed = line.strip();
        if (!trimmed.startsWith("{")) {
            return Optional.empty();
        }
        JsonNode root = JsonFields.readObject(trimmed);
        JsonNode transaction = root.get("transaction");
        if (transaction == null || !transaction.isObject()) {
            return Optional.empty();
        }
        String id = JsonFields.requiredString(transaction, "id");
        long nanos = JsonFields.requiredPositiveLong(transaction, "unix_timestamp");
        boolean interrupted = JsonFields.requiredBoolean(transaction, "is_interrupted");
        JsonNode request = transaction.path("request");

        List<JsonNode> messages = JsonFields.array(root, "messages");
        int terminating = interrupted ? indexOfDenial(messages) : -1;
        List<MatchedRule> matched = new ArrayList<>();
        for (int i = 0; i < messages.size(); i++) {
            if (i != terminating) {
                matched.add(new MatchedRule(ruleId(messages.get(i)), null, null, null));
            }
        }
        String uri = JsonFields.optionalString(request, "uri");
        RequestSummary summary = new RequestSummary(
                JsonFields.optionalString(request, "method"),
                path(uri),
                query(uri),
                JsonFields.optionalString(transaction, "client_ip"));
        return Optional.of(new WafEvent(
                WafLogFormat.CORAZA_AUDIT_JSON,
                id,
                Instant.ofEpochSecond(0, nanos),
                testId(request.path("headers")),
                interrupted ? "BLOCK" : "ALLOW",
                terminating >= 0 ? ruleId(messages.get(terminating)) : null,
                null,
                null,
                matched,
                List.of(),
                List.of(),
                summary,
                null));
    }

    private static int indexOfDenial(List<JsonNode> messages) {
        for (int i = 0; i < messages.size(); i++) {
            String error = JsonFields.optionalString(messages.get(i), "error_message");
            if (error != null && ACCESS_DENIED.matcher(error).lookingAt()) {
                return i;
            }
        }
        return -1;
    }

    private static String ruleId(JsonNode message) {
        JsonNode data = message.get("data");
        if (data == null || !data.isObject()) {
            throw new WafLogParseException("message without rule data (audit log part K is required)");
        }
        JsonNode id = data.get("id");
        if (id == null || !id.isIntegralNumber() || !id.canConvertToLong()) {
            throw new WafLogParseException("message without rule id");
        }
        return Long.toString(id.longValue());
    }

    /** Coraza는 헤더를 이름 → 값 배열로 남긴다. */
    private static String testId(JsonNode headers) {
        for (Map.Entry<String, JsonNode> header : headers.properties()) {
            if (header.getKey().equalsIgnoreCase(WafEvent.TEST_ID_HEADER)) {
                JsonNode values = header.getValue();
                return values.isArray() && !values.isEmpty()
                        ? WafEvent.testIdOrNull(JsonFields.text(values.get(0)))
                        : null;
            }
        }
        return null;
    }

    private static String path(String uri) {
        if (uri == null) {
            return null;
        }
        int q = uri.indexOf('?');
        return q < 0 ? uri : uri.substring(0, q);
    }

    /** AWS의 빈 {@code args}와 맞춰, 쿼리가 없거나 비어 있으면 null. */
    private static String query(String uri) {
        if (uri == null) {
            return null;
        }
        int q = uri.indexOf('?');
        return q < 0 || q == uri.length() - 1 ? null : uri.substring(q + 1);
    }
}
