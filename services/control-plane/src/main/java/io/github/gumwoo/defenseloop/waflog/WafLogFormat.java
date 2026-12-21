package io.github.gumwoo.defenseloop.waflog;

/** 수집할 수 있는 WAF 로그 형식. */
public enum WafLogFormat {
    /** coraza-crs 이미지가 표준 출력에 쓰는 JSON 감사 로그. 감사 로그가 아닌 줄(Caddy 로그, 시작 메시지)이 섞여 있다. */
    CORAZA_AUDIT_JSON,
    /** AWS WAF 로그. 한 줄에 기록 하나다. */
    AWS_WAF
}
