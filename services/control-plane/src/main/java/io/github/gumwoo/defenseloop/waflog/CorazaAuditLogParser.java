package io.github.gumwoo.defenseloop.waflog;

import io.github.gumwoo.defenseloop.waflog.WafEvent.MatchedData;
import io.github.gumwoo.defenseloop.waflog.WafEvent.MatchedRule;
import io.github.gumwoo.defenseloop.waflog.WafEvent.RequestSummary;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.UnaryOperator;
import java.util.regex.MatchResult;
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

    /** Coraza가 {@code [이름 "값"]}의 값을 적는 모양. 값 안의 따옴표와 역슬래시 앞에는 역슬래시가 있다. */
    private static final String QUOTED = "\"((?:[^\"\\\\]|\\\\.)*+)\"";

    /**
     * 메시지 안의 걸린 값. 규칙 ID와 같은 이유로 맞는 것 중 마지막을 쓴다. {@code [data "}만 찾지 않고 규칙 ID부터 항목을 차례로 읽는다(사이에 rev와 msg가 있다). 요청 값이 {@code
     * [data }로 끝나면 닫는 따옴표와 붙어 새 항목의 시작처럼 보이기 때문이다.
     */
    private static final Pattern DATA =
            Pattern.compile("\\[id \"[0-9]+\"](?: \\[\\w+ " + QUOTED + "]){0,2}? \\[data " + QUOTED + "]");

    /** Coraza는 값을 Go의 {@code %q}로 적는다. */
    private static final Pattern GO_ESCAPE =
            Pattern.compile("\\\\(?:x([0-9a-f]{2})|u([0-9a-f]{4})|U([0-9a-f]{8})|(.))");

    private final UnaryOperator<String> accountHmac;

    CorazaAuditLogParser(UnaryOperator<String> accountHmac) {
        this.accountHmac = accountHmac;
    }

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
        List<MatchedData> matchedData = new ArrayList<>();
        for (int i = 0; i < messages.size(); i++) {
            String ruleId = ruleId(messages.get(i));
            if (i != terminating) {
                matched.add(new MatchedRule(ruleId, null, null, null));
            }
            String data = matchedData(JsonFields.optionalString(messages.get(i), "error_message"));
            if (!data.isEmpty()) {
                matchedData.add(new MatchedData(ruleId, data));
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
                WafEvent.testIdOrNull(header(request, WafEvent.TEST_ID_HEADER)),
                interrupted ? "BLOCK" : "ALLOW",
                terminating >= 0 ? ruleId(messages.get(terminating)) : null,
                null,
                null,
                matched,
                matchedData,
                List.of(),
                List.of(),
                summary,
                accountHmac.apply(header(request, WafEvent.AUTHORIZATION_HEADER)),
                status(transaction.path("response")),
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

    /** 값이 없거나 규칙이 값을 남기지 않으면 빈 문자열. */
    private static String matchedData(String error) {
        String data = "";
        Matcher matcher = DATA.matcher(error);
        while (matcher.find()) {
            data = matcher.group(2);
        }
        return GO_ESCAPE.matcher(data).replaceAll(escape -> Matcher.quoteReplacement(unescape(escape)));
    }

    /** NUL은 {@link JsonFields#text}처럼, UTF-8이 아닌 바이트(Coraza가 글자 중간에서 자른 것 등)도 U+FFFD로 바꾼다. */
    private static String unescape(MatchResult escape) {
        if (escape.group(4) != null) {
            return switch (escape.group(4)) {
                case "a" -> "\u0007";
                case "b" -> "\b";
                case "f" -> "\f";
                case "n" -> "\n";
                case "r" -> "\r";
                case "t" -> "\t";
                case "v" -> "\u000B";
                default -> escape.group(4);
            };
        }
        boolean oneByte = escape.group(1) != null;
        int code = Integer.parseUnsignedInt(escape.group().substring(2), 16);
        boolean unusable = code == 0 || !Character.isValidCodePoint(code) || oneByte && code >= 0x80;
        return unusable ? "\uFFFD" : Character.toString(code);
    }

    /** Coraza는 헤더를 이름 → 값 배열로 남긴다. 값이 여럿이면 처음 것을 준다. */
    private static String header(JsonNode request, String name) {
        for (Map.Entry<String, JsonNode> header : request.path("headers").properties()) {
            if (header.getKey().equalsIgnoreCase(name)) {
                JsonNode values = header.getValue();
                return values.isArray() && !values.isEmpty() ? JsonFields.text(values.get(0)) : null;
            }
        }
        return null;
    }

    /**
     * 응답을 받기 전에 끝난 요청은 0으로 남는다. {@code Expect: 100-continue}로 보내면 앱이 뒤에 준 200 대신 먼저 준 100이 남는다. 둘 다 앱의 답을 알 수 없으므로
     * null.
     */
    private static Integer status(JsonNode response) {
        Long status = JsonFields.lenientLong(response, "status");
        return status != null && status >= 200 && status <= 599 ? status.intValue() : null;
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
