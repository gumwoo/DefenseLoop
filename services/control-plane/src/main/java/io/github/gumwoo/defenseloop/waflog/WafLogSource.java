package io.github.gumwoo.defenseloop.waflog;

import java.time.Duration;

/** WAF 하나의 로그를 가져와 저장한다. */
public interface WafLogSource {

    /** 이 로그를 남긴 WAF의 자산 ID(asset.id). */
    String assetId();

    /**
     * 최근 period 동안 남은 로그를 가져와 저장한다. 이미 저장한 이벤트는 건너뛰므로 겹치게 불러도 된다. 방금 보낸 요청의 로그는 아직 없을 수 있다.
     *
     * <p>예외가 나면 앞부분만 저장됐을 수 있다. 다시 부르면 된다.
     */
    void collect(Duration period);
}
