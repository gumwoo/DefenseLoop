package io.github.gumwoo.defenseloop.execution;

/** 쓴 정책이 WAF에 반영됐는지. */
public enum Propagation {
    /** WAF가 이 정책으로 요청을 검사한다. 재검증을 시작해도 된다. */
    ACTIVE,
    /** 아직 이 정책으로 검사하지 않는다. 실패가 아니다. 나중에 다시 확인한다. */
    PENDING,
    /** 우리가 쓴 뒤 정책이 바뀌었다. */
    CHANGED
}
