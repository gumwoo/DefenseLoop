package io.github.gumwoo.defenseloop.collector;

import java.time.DateTimeException;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.temporal.ChronoUnit;
import java.time.temporal.TemporalAccessor;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;
import tools.jackson.core.JacksonException;
import tools.jackson.core.StreamWriteFeature;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.cfg.JsonNodeFeature;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

/** 소스들이 같이 쓰는 JSON 읽기와 근거 내용 쓰기. 값이 없거나 형식이 틀리면 {@link SourceException}을 던진다. */
final class Json {

    static final Pattern CVE_ID = Pattern.compile("CVE-[0-9]{4}-[0-9]{4,19}");

    /** 키 순서를 고정한다. 원문이 키 순서만 바꿔도 다른 근거가 되지 않게 한다. */
    private static final JsonMapper MAPPER = JsonMapper.builder()
            .enable(JsonNodeFeature.WRITE_PROPERTIES_SORTED)
            .enable(StreamWriteFeature.WRITE_BIGDECIMAL_AS_PLAIN)
            .build();

    private Json() {}

    static JsonNode readObject(byte[] body) {
        JsonNode node;
        try {
            node = MAPPER.readTree(body);
        } catch (JacksonException e) {
            throw new SourceException("JSON이 아님"); // 예외 메시지에 본문 조각이 들어 있다.
        }
        if (!node.isObject()) {
            throw new SourceException("JSON 객체가 아님");
        }
        return node;
    }

    static ObjectNode object() {
        return MAPPER.createObjectNode();
    }

    static ArrayNode array() {
        return MAPPER.createArrayNode();
    }

    static String write(ObjectNode content) {
        return MAPPER.writeValueAsString(content);
    }

    static String text(JsonNode parent, String field) {
        JsonNode node = parent.path(field);
        if (!node.isString() || node.stringValue().isBlank()) {
            throw new SourceException(field + "가 없음");
        }
        return node.stringValue();
    }

    static int count(JsonNode parent, String field) {
        JsonNode node = parent.path(field);
        if (!node.isInt() || node.intValue() < 0) {
            throw new SourceException(field + "가 없음");
        }
        return node.intValue();
    }

    /** 없으면 빈 목록. 있는데 배열이 아니면 형식이 바뀐 것이므로 없는 것으로 치지 않는다. */
    static List<JsonNode> optionalArray(JsonNode parent, String field) {
        JsonNode node = parent.path(field);
        if (node.isMissingNode() || node.isNull()) {
            return List.of();
        }
        if (!node.isArray()) {
            throw new SourceException(field + "가 배열이 아님");
        }
        return List.copyOf(node.values());
    }

    /** 없으면 빈 목록. 있는데 객체의 배열이 아니면 형식이 바뀐 것이다. */
    static List<JsonNode> optionalObjects(JsonNode parent, String field) {
        List<JsonNode> values = optionalArray(parent, field);
        if (!values.stream().allMatch(JsonNode::isObject)) {
            throw new SourceException(field + "에 객체가 아닌 항목이 있음");
        }
        return values;
    }

    /** 있는 필드만 그대로 옮긴다. */
    static void copy(JsonNode from, ObjectNode to, String... fields) {
        for (String field : fields) {
            JsonNode value = from.path(field);
            if (!value.isMissingNode() && !value.isNull()) {
                to.set(field, value);
            }
        }
    }

    /** CVSS 점수 하나. 점수나 벡터가 없으면 형식이 바뀐 것이다. 빈 항목을 넣으면 CVSS가 있는 것으로 읽힌다. */
    static void copyCvss(JsonNode score, ObjectNode to) {
        text(score, "vectorString");
        double baseScore = score.path("baseScore").asDouble(-1);
        if (!score.path("baseScore").isNumber() || baseScore < 0 || baseScore > 10) {
            throw new SourceException("baseScore가 0~10의 수가 아님");
        }
        copy(score, to, "version", "baseScore", "baseSeverity", "vectorString");
    }

    /** 값이 비어 있으면 notProvided에 이름을 적는다. 필드가 그냥 없으면 읽는 쪽이 낮은 위험으로 볼 수 있다. */
    static void putOrMarkMissing(ObjectNode content, String field, JsonNode value) {
        if (value.isEmpty()) {
            content.withArray("notProvided").add(field);
        } else {
            content.set(field, value);
        }
    }

    /** [{lang, value}] 가운데 영어로 된 첫 값을 description으로 옮긴다. */
    static void copyEnglish(List<JsonNode> texts, ObjectNode to) {
        texts.stream()
                .filter(text ->
                        text.path("lang").asString("").toLowerCase(Locale.ROOT).startsWith("en"))
                .findFirst()
                .ifPresent(text -> to.put("description", text(text, "value")));
    }

    static Instant time(JsonNode parent, String field) {
        return time(text(parent, field), field);
    }

    /**
     * 시간대가 없으면 UTC로 읽는다. NVD와 오래된 CVE 레코드가 시간대를 적지 않는다.
     *
     * <p>DB는 마이크로초까지 저장하며 반올림한다. 자르지 않으면 같은 원문이 저장된 시각보다 앞서 보여 옛 사본으로 무시될 수 있다.
     */
    static Instant time(String value, String field) {
        try {
            TemporalAccessor time =
                    DateTimeFormatter.ISO_DATE_TIME.parseBest(value, OffsetDateTime::from, LocalDateTime::from);
            Instant instant = time instanceof OffsetDateTime offset
                    ? offset.toInstant()
                    : ((LocalDateTime) time).toInstant(ZoneOffset.UTC);
            return instant.truncatedTo(ChronoUnit.MICROS);
        } catch (DateTimeException e) {
            throw new SourceException(field + "가 시각이 아님");
        }
    }
}
