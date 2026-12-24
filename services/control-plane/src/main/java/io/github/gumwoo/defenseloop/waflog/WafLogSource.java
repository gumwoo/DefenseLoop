package io.github.gumwoo.defenseloop.waflog;

import java.time.Duration;

/** WAF 하나의 로그를 가져와 저장한다. */
public interface WafLogSource {

    /** 이 로그를 남긴 WAF의 자산 ID(asset.id). */
    String assetId();

    /** 저장하는 이벤트의 형식. */
    WafLogFormat format();

    /** 요청이 온 뒤 그 로그를 읽을 수 있게 될 때까지 걸릴 수 있는 시간. 로그를 늘 읽는 쪽은 앞서 읽은 데와 이만큼 겹쳐 읽는다. */
    Duration maxDelay();

    /**
     * 같은 로그를 따로 읽는 것. 읽던 자리를 나누지 않고, 다른 쪽이 읽는 동안 기다리지도 않는다. 이 로그를 읽는 곳이 하나 더 늘 때 쓴다.
     */
    default WafLogSource newReader() {
        return this;
    }

    /**
     * 최근 period 동안 남은 로그를 가져와 저장한다. 이미 저장한 이벤트는 건너뛰므로 겹치게 불러도 된다. 방금 보낸 요청의 로그는 아직 없을 수 있다.
     *
     * <p>예외가 나면 앞부분만 저장됐을 수 있다. 다시 부르면 된다.
     *
     * @throws WafLogUnfinishedException 실패한 것이 아니라 시간 안에 다 읽지 못했다
     */
    void collect(Duration period);
}
