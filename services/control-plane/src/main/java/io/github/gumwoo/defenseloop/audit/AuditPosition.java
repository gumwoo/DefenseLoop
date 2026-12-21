package io.github.gumwoo.defenseloop.audit;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * audit_log 안에서 한 기록의 위치. 그 행을 쓴 트랜잭션 ID(txId), 행 ID(id) 순으로 정렬한다.
 *
 * <p>콘솔 SSE의 이벤트 ID로 쓰므로 문자열 형식({@code <txId>-<id>})은 바꾸지 않는다. 이렇게 정렬하는 이유는 docs/design/incident-events.md에 있다.
 */
public record AuditPosition(long txId, long id) {

    private static final Pattern FORMAT = Pattern.compile("(\\d{1,19})-(\\d{1,19})");

    public AuditPosition {
        if (txId < 0 || id < 0) {
            throw new IllegalArgumentException("audit position must not be negative: " + txId + "-" + id);
        }
    }

    /**
     * {@link #format()}이 만든 문자열을 읽는다.
     *
     * @throws IllegalArgumentException 형식이 다르거나 숫자가 long 범위를 넘을 때
     */
    public static AuditPosition parse(String value) {
        Matcher matcher = value == null ? null : FORMAT.matcher(value);
        if (matcher == null || !matcher.matches()) {
            throw new IllegalArgumentException("invalid audit position");
        }
        try {
            return new AuditPosition(Long.parseLong(matcher.group(1)), Long.parseLong(matcher.group(2)));
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("invalid audit position", e);
        }
    }

    public String format() {
        return txId + "-" + id;
    }
}
