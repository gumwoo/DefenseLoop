package io.github.gumwoo.defenseloop.collector;

/** 원문을 받지 못했거나 형식이 틀렸다. 메시지는 collection_run.error에 남으므로 응답 본문이나 키를 넣지 않는다. */
class SourceException extends RuntimeException {

    SourceException(String message) {
        super(message);
    }

    /** 이 CVE만의 문제가 아니라 소스에 닿지 못한다. 이어지면 다음 CVE도 부르지 않는다. */
    static final class Unavailable extends SourceException {

        Unavailable(String message) {
            super(message);
        }
    }
}
