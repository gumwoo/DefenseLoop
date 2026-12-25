package io.github.gumwoo.defenseloop.execution;

import java.util.function.Supplier;

/** 되돌려도 되는지 정하는 규칙. 어느 정책이든 같다. */
final class Rollback {

    private Rollback() {}

    /**
     * @param current 지금 읽은 정책
     * @param write 변경 전 정책을 current 위에 쓴다. 되돌려도 될 때만 부른다
     */
    static ChangeResult decide(
            PolicySnapshot current, PolicySnapshot applied, PolicySnapshot before, Supplier<ChangeResult> write) {
        if (current.sha256().equals(before.sha256())) {
            return new ChangeResult.Applied(current); // 앞서 되돌렸는데 응답을 받지 못하고 다시 부른 경우
        }
        if (!current.sha256().equals(applied.sha256())) {
            return new ChangeResult.Conflict();
        }
        return write.get();
    }
}
