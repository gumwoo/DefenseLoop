package io.github.gumwoo.defenseloop.waflog;

import io.github.gumwoo.defenseloop.waflog.WafEvent.MatchedRule;
import io.github.gumwoo.defenseloop.waflog.WafEvent.RequestSummary;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import tools.jackson.databind.JsonNode;

/**
 * coraza-crs 이미지의 JSON 감사 로그 한 줄을 이벤트로 바꾼다.
 *
 * <p>감사 로그 부분 H가 있어야 규칙 ID를 읽을 수 있다. 로컬 배포는 {@code CORAZA_AUDIT_LOG_PARTS=ABFHZ}로 둔다. 규칙 ID가 구조화돼 있는 부분 K는 H와
 * 같이 켜면 기록 크기가 걸린 값 수의 제곱으로 늘어 쓰지 않는다.
 */
final class CorazaAuditLogParser {

    /**
     * 차단 동작을 낸 규칙의 메시지는 이렇게 시작한다. 감사 로그에 차단 규칙을 가리는 구조화된 필드가 없어 메시지 앞부분으로 가린다. 메시지 뒤쪽에는 요청 URI 같은
     * 공격자 문자열이 들어가므로 앞부분에 고정해 비교한다.
     */
    private static final Pattern ACCESS_DENIED = Pattern.compile("\\[client \"[^\"]*\"] Coraza: Access denied");

    /**
     * 메시지 안의 규칙 ID. 규칙의 msg 문구가 이 앞에 그대로 들어가는데 거기에는 요청 값이 섞일 수 있어, 맞는 것 중 마지막을 쓴다. 뒤에 나오는 요청 값은 Coraza가
     * 따옴표를 이스케이프해 이 패턴에 맞지 않는다.
     */
    private static final Pattern RULE_ID = Pattern.compile("\\[id \"([0-9]+)\"]");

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
        String error = JsonFields.optionalString(message, "error_message");
        if (error == null || error.isEmpty()) {
            throw new WafLogParseException("message without error_message (audit log part H is required)");
        }
        String id = null;
        Matcher matcher = RULE_ID.matcher(error);
        while (matcher.find()) {
            id = matcher.group(1);
        }
        if (id == null) {
            throw new WafLogParseException("message without rule id");
        }
        return id;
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
