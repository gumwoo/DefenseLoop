package io.github.gumwoo.defenseloop.evidence;

import java.time.Instant;

/**
 * 근거로 붙일 WAF 로그 하나.
 *
 * @param wafEventId {@code waf_event.id}
 * @param sourceRef 원본 로그의 ID
 * @param content 근거의 내용. 요청을 보낸 쪽이 쓴 값이 들어 있다
 * @param collectedAt 로그를 저장한 시각
 */
public record WafLogFact(long wafEventId, String sourceRef, String content, Instant collectedAt) {}
