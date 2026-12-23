package io.github.gumwoo.defenseloop.aws;

/** AWS가 요청을 거절했거나 처리하다 실패했다. */
public final class AwsApiException extends RuntimeException {

    private final int status;
    private final String code;

    /** @param message AWS가 준 설명. 계정 ID가 든 ARN이 섞일 수 있어 로그에만 남긴다 */
    AwsApiException(String operation, int status, String code, String message) {
        super(operation + " failed: " + status + " " + code + ": " + message);
        this.status = status;
        this.code = code;
    }

    /** AWS가 요청을 처리하지 않고 거절했는지. 아니면(5xx) 처리됐는지 알 수 없다. */
    public boolean rejected() {
        return status >= 400 && status < 500;
    }

    /** 오류 이름. 영문자만 있다. */
    public String code() {
        return code;
    }
}
