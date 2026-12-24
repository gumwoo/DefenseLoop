package io.github.gumwoo.defenseloop.execution;

import java.util.Optional;
import java.util.function.Supplier;

/** 변경분을 적용하면 정책이 어떻게 되는지 쓰기 전에 본 결과. */
public sealed interface Preview {

    /** @param sha256 적용했을 때의 정책 사양 해시. {@link PolicySnapshot#sha256()}과 같은 방법으로 낸다 */
    record Target(String sha256) implements Preview {}

    /** @param reason {@link ChangeResult.NotApplicable}과 같다 */
    record NotApplicable(String reason) implements Preview {}

    /**
     * @param obstacle 적용할 수 없는 이유
     * @param spec 적용했을 때의 정책 사양. 적용할 수 있을 때만 부른다
     */
    static Preview of(Optional<String> obstacle, Supplier<String> spec) {
        return obstacle.<Preview>map(NotApplicable::new).orElseGet(() -> new Target(PolicySnapshot.sha256(spec.get())));
    }
}
