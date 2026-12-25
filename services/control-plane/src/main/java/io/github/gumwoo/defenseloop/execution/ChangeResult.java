package io.github.gumwoo.defenseloop.execution;

/** 정책을 바꾸려 한 결과. Applied가 아니면 아무것도 바꾸지 않았다. */
public sealed interface ChangeResult {

    /** 정책을 썼다. 켜졌는지는 따로 확인한다(WAF는 {@link WafAdapter#verify}, 네트워크 정책은 연결 시험). */
    record Applied(PolicySnapshot current) implements ChangeResult {}

    /** 기준으로 삼은 정책이 그 사이 바뀌었다. */
    record Conflict() implements ChangeResult {}

    /**
     * 지금은 이 변경을 할 수 없다. 자동으로 다시 시도하지 않고 사람이 사유를 본다. 앞서 쓴 결과를 모르는 채 이어받은 시도만 예외다(docs/design/job-recovery.md).
     *
     * @param reason 감사 기록에 남길 수 있는 문구. 정책이나 로그에서 온 값은 넣지 않는다
     */
    record NotApplicable(String reason) implements ChangeResult {}
}
