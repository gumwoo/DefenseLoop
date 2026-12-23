package io.github.gumwoo.defenseloop.evidence;

import static io.github.gumwoo.defenseloop.evidence.WafRuleKind.*;
import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class WafRuleKindTest {

    @ParameterizedTest
    @CsvSource({
        "913100, CONTENT",
        "930120, CONTENT",
        "934100, CONTENT",
        "941100, CONTENT",
        "942100, CONTENT",
        "943100, CONTENT",
        "944150, CONTENT",
        "911100, POLICY",
        "949110, NOT_DETECTION",
        "959100, NOT_DETECTION",
        "980170, NOT_DETECTION",
        "200002, NOT_DETECTION",
        "10000, NOT_DETECTION",
        "defenseloop-policy-probe, NOT_DETECTION",
        "Default_Action, NOT_DETECTION",
        "920350, UNCLASSIFIED",
        "921110, UNCLASSIFIED",
        "9421000, UNCLASSIFIED",
        "SQLi_BODY, UNCLASSIFIED",
    })
    void kindOfRule(String ruleId, WafRuleKind kind) {
        assertThat(WafRuleKind.of(ruleId)).isEqualTo(kind);
    }
}
