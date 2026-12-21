package io.github.gumwoo.defenseloop.validation;

import io.github.gumwoo.defenseloop.contract.AnalysisResult;
import java.util.List;

/** 검증 결과. 하나라도 어기면 통과하지 못한다. */
public sealed interface ValidationResult {

    /** 모든 규칙을 통과했다. result는 계약 스키마를 통과한 분석 결과다. */
    record Valid(AnalysisResult result) implements ValidationResult {}

    /** 어긴 규칙. 규칙 순서, 같은 규칙 안에서는 분석 결과에 나온 순서다. 형식 오류는 스키마 검증기가 돌려준 순서다. */
    record Rejected(List<Violation> violations) implements ValidationResult {

        public Rejected {
            violations = List.copyOf(violations);
            if (violations.isEmpty()) {
                throw new IllegalArgumentException("rejected without violations");
            }
        }
    }
}
