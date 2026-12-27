package io.github.gumwoo.defenseloop.validation;

/**
 * 검증 실패 하나. 분석 결과에 담긴 값은 넣지 않는다(모델이 쓴 문자열이다).
 *
 * @param code 어긴 규칙
 * @param path 분석 결과 안의 위치(JSON Pointer). 빈 문자열은 분석 결과 전체이거나(읽을 수 없는 JSON 등) 분석 결과 밖의 값이 원인일 때다
 */
public record Violation(Code code, String path) {

    /** 규칙마다 하나. docs/design/plan-validation.md의 표와 같다. */
    public enum Code {
        /** JSON이 아니거나 계약 스키마에 맞지 않는다. 다른 규칙은 보지 않는다. */
        SCHEMA_INVALID,
        /** 다른 사건의 분석 결과다. */
        INCIDENT_MISMATCH,
        /** 인용한 근거를 이 사건에 제공하지 않았다. */
        EVIDENCE_NOT_PROVIDED,
        /** 영향 자산이 등록돼 있지 않다. */
        ASSET_NOT_REGISTERED,
        /** 대상 자산의 종류에서 나올 수 없는 사건 유형이다. */
        INCIDENT_TYPE_MISMATCH,
        /** 모델이 사람 판단을 골랐다. */
        MANUAL_REQUIRED_SELECTED,
        /** 대응이 필요 없다고 답했다. 놓친 공격이 조용히 닫히지 않게 사람이 확인하고 닫는다. */
        NO_ACTION_SELECTED,
        /** 허용 목록에 없는 템플릿이다. */
        TEMPLATE_NOT_ALLOWED,
        /** 영향 자산이 비어 있다. */
        IMPACT_SCOPE_EMPTY,
        /** WAF 로그만으로 판단할 수 없는데 대응을 골랐다. 모델의 답이 아니라 control-plane이 로그로 정한다. */
        UNCERTAINTY_HIGH,
        /** 대응할 자산이 정해지지 않았다. */
        TARGET_MISSING,
        /** 템플릿을 적용할 수 없는 자산 종류다. */
        TARGET_KIND_NOT_ALLOWED
    }
}
