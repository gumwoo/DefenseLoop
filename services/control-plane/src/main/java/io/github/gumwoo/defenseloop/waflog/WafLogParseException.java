package io.github.gumwoo.defenseloop.waflog;

/** 이벤트로 보이는 줄에서 필요한 값을 읽지 못했다. 메시지에는 로그 값을 넣지 않는다(공격자가 쓴 문자열이다). */
class WafLogParseException extends RuntimeException {

    WafLogParseException(String reason) {
        super(reason);
    }
}
