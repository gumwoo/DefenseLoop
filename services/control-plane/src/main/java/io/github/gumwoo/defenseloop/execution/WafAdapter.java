package io.github.gumwoo.defenseloop.execution;

import java.net.URI;
import java.util.Optional;
import java.util.Set;

/**
 * WAF 하나의 정책을 조회·적용·검증·롤백한다. 규칙은 docs/design/waf-adapter.md를 따른다.
 *
 * <p>어댑터는 설정으로 정한 대상 하나만 다룬다. 사건 상태, 작업, DB는 모른다. 기다리거나 다시 시도하지 않는다.
 *
 * <p>예외는 결과를 모른다는 뜻이다. 호출이 WAF에 반영됐을 수도 있으므로, 다시 부르기 전에 {@link #read()}로 현재 사양을 확인한다.
 */
public interface WafAdapter {

    /** 이 어댑터가 다루는 대상의 자산 ID(asset.id). */
    String assetId();

    /** 요청을 보내면 이 WAF가 검사해 앱으로 넘기는 주소. 재검증 요청을 여기로 보낸다. */
    URI entryUrl();

    PolicySnapshot read();

    /** 이 정책에서 차단인 규칙. 정책만 보고 알 수 없으면 빈 값이다. WAF를 부르지 않는다. */
    Optional<Set<String>> blockedRules(PolicySnapshot policy);

    /** 이 정책에서 동작을 바꿔도 되는 규칙인지. 요청을 탐지하지 않는 제어 규칙은 정상 요청에도 걸리므로 바꾸지 않는다. WAF를 부르지 않는다. */
    boolean canChange(PolicySnapshot policy, String ruleId);

    /**
     * {@link #apply}가 쓸 사양의 해시를 미리 낸다. WAF를 부르지 않는다. 쓴 결과를 모르게 되면 이 해시와 지금 정책을 비교해 반영됐는지 가린다.
     */
    Preview preview(PolicySnapshot base, RuleActionChange change);

    /**
     * base에 변경분만 더한 정책으로 바꾼다. 바꿀 규칙을 정할 때의 사양과 base가 같은지는 부르는 쪽이 해시로 먼저 확인한다.
     *
     * @param base {@link #read()}로 읽은 현재 정책. 읽은 뒤 다른 변경이 끼어들었으면 바꾸지 않는다
     */
    ChangeResult apply(PolicySnapshot base, RuleActionChange change);

    /** 우리가 쓴 정책이 그대로 있고 WAF가 그 정책으로 요청을 검사하는지 한 번 확인한다. */
    Propagation verify(PolicySnapshot applied);

    /**
     * 현재 정책이 우리가 적용한 정책(applied)과 같을 때만 변경 전 정책(before)으로 되돌린다. 다르면 바꾸지 않는다. 이미 before와
     * 같으면 쓰지 않고 Applied를 돌려준다.
     */
    ChangeResult rollback(PolicySnapshot applied, PolicySnapshot before);
}
