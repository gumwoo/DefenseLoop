package io.github.gumwoo.defenseloop.execution;

import java.nio.charset.StandardCharsets;
import tools.jackson.databind.SerializationFeature;
import tools.jackson.databind.json.JsonMapper;

/**
 * 한 시점의 정책(WAF, NetworkPolicy) 사양 전체. 정책 버전 테이블(policy_revision)의 spec, spec_sha256, lock_token에 대응한다.
 *
 * @param spec JSON. 키 순서와 공백을 맞춰 담는다. 정책 버전 테이블(JSONB)에 넣었다 꺼내면 둘 다 바뀌는데, 그래도 해시가 같아야 한다
 * @param lockToken 이 사양의 버전. 그 뒤 다른 변경이 끼어들면 이 값으로 요청한 변경은 실패한다
 */
public record PolicySnapshot(String spec, String lockToken) {

    private static final JsonMapper JSON = JsonMapper.builder()
            .enable(SerializationFeature.ORDER_MAP_ENTRIES_BY_KEYS)
            .build();

    public PolicySnapshot {
        spec = canonical(spec);
        if (lockToken.isBlank()) { // 버전 없이 쓰면 다른 변경을 덮어쓸 수 있다.
            throw new IllegalArgumentException("lockToken이 비어 있다");
        }
    }

    /** 키 순서와 공백을 맞춘 JSON. 내용이 같으면 글자도 같다. */
    static String canonical(String json) {
        return JSON.writeValueAsString(JSON.readValue(json, Object.class));
    }

    /** spec의 SHA-256. 두 시점의 정책이 같은지는 lockToken이 아니라 이 값으로 본다. */
    public String sha256() {
        return sha256(spec);
    }

    /** 아직 쓰지 않아 lockToken이 없는 사양의 해시. 쓴 뒤에 읽은 {@link #sha256()}과 같다. */
    static String sha256(String spec) {
        return Sha256.hex(canonical(spec).getBytes(StandardCharsets.UTF_8));
    }
}
