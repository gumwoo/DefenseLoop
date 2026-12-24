package io.github.gumwoo.defenseloop.waflog;

/** 읽다가 실패한 것이 아니라, 정해진 시간 안에 다 읽지 못했다. 읽은 데까지는 저장했고, 다시 부르면 그 자리에서 이어 읽는다. */
public class WafLogUnfinishedException extends IllegalStateException {

    public WafLogUnfinishedException(String message) {
        super(message);
    }
}
