package io.github.gumwoo.defenseloop.waflog;

import java.util.List;
import tools.jackson.core.JacksonException;
import tools.jackson.core.StreamReadConstraints;
import tools.jackson.core.TokenStreamFactory;
import tools.jackson.core.json.JsonFactory;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** 두 파서가 같이 쓰는 JSON 읽기. 값이 없거나 형식이 틀리면 {@link WafLogParseException}을 던진다. */
final class JsonFields {

    /**
     * WAF 로그 전용 매퍼. Coraza는 요청 헤더 이름을 JSON 키로 남기는데 Jackson 기본값은 키를 50,000자까지만 받는다. 그보다 긴 헤더 이름 하나로 감사 줄 전체가
     * 거절되지 않게 키도 문자열 값과 같은 한도로 둔다. 해시가 같은 헤더 이름 수백 개로도 거절되지 않게, 그 수를 세는 기능은 끈다.
     */
    private static final JsonMapper JSON = JsonMapper.builder(JsonFactory.builder()
                    .streamReadConstraints(StreamReadConstraints.builder()
                            .maxNameLength(StreamReadConstraints.DEFAULT_MAX_STRING_LEN)
                            .build())
                    .disable(TokenStreamFactory.Feature.CANONICALIZE_PROPERTY_NAMES)
                    .build())
            .build();

    private JsonFields() {}

    static JsonNode readObject(String line) {
        JsonNode node;
        try {
            node = JSON.readTree(line);
        } catch (JacksonException e) {
            throw new WafLogParseException("not valid JSON");
        }
        if (node == null || !node.isObject()) {
            throw new WafLogParseException("not a JSON object");
        }
        return node;
    }

    static String optionalString(JsonNode parent, String field) {
        return text(parent.get(field));
    }

    /**
     * 문자열이면 값을, 아니면 null. NUL 문자는 U+FFFD로 바꾼다. PostgreSQL TEXT·JSONB는 NUL을 받지 못하는데, 그런 줄을 거절하면 요청 값에 NUL을 넣은 요청이
     * 로그에서 사라진다.
     */
    static String text(JsonNode node) {
        if (node == null || !node.isString()) {
            return null;
        }
        return node.stringValue().replace('\u0000', '\uFFFD');
    }

    static String requiredString(JsonNode parent, String field) {
        String value = optionalString(parent, field);
        if (value == null || value.isEmpty()) {
            throw new WafLogParseException("missing " + field);
        }
        return value;
    }

    /** 양의 정수. 0 이하는 시각으로 쓸 수 없어 없는 값으로 본다. */
    static long requiredPositiveLong(JsonNode parent, String field) {
        JsonNode node = parent.get(field);
        if (node == null || !node.isIntegralNumber() || !node.canConvertToLong() || node.longValue() <= 0) {
            throw new WafLogParseException("missing " + field);
        }
        return node.longValue();
    }

    static boolean requiredBoolean(JsonNode parent, String field) {
        JsonNode node = parent.get(field);
        if (node == null || !node.isBoolean()) {
            throw new WafLogParseException("missing " + field);
        }
        return node.booleanValue();
    }

    /** 정수이거나 정수로 된 문자열이면 값을, 아니면 null. AWS 예시에 evaluationWindowSec가 문자열로 나온다. */
    static Long lenientLong(JsonNode parent, String field) {
        JsonNode node = parent.get(field);
        if (node == null) {
            return null;
        }
        if (node.isIntegralNumber() && node.canConvertToLong()) {
            return node.longValue();
        }
        if (node.isString() && node.stringValue().matches("\\d{1,18}")) {
            return Long.parseLong(node.stringValue());
        }
        return null;
    }

    /** 배열이 아니거나 없으면 빈 목록. */
    static List<JsonNode> array(JsonNode parent, String field) {
        JsonNode node = parent.get(field);
        return node != null && node.isArray() ? List.copyOf(node.values()) : List.of();
    }
}
