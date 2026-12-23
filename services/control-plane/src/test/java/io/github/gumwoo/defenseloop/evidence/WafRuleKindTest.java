package io.github.gumwoo.defenseloop.evidence;

import static io.github.gumwoo.defenseloop.evidence.WafRuleKind.*;
import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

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
        "SQLi_BODY, CONTENT",
        "SizeRestrictions_BODY, POLICY",
        "AWSManagedRulesSQLiRuleSet, UNCLASSIFIED",
        "SQLi_BODi, UNCLASSIFIED",
        "WordPressExploitableCommands_BODY, UNCLASSIFIED",
    })
    void kindOfRule(String ruleId, WafRuleKind kind) {
        assertThat(WafRuleKind.of(ruleId)).isEqualTo(kind);
    }

    /** 미니 스택에 넣은 AWS 규칙 45개. 요청 형태를 보는 규칙은 Terraform이 관측으로 남기는 것이고, 나머지는 차단 실행에서 Block으로 둔 것이다. */
    @Test
    void rulesOfTheMiniStackAreAllClassified() throws IOException {
        List<String> form = names(read("../../infra/terraform/mini-stack/request-form-rules.json"));
        List<String> content = names(read("../../experiments/probe-aws-waf-request-set/results-v1/block/env.json")
                .get("blockingRules"));

        assertThat(form)
                .hasSize(9)
                .allSatisfy(id -> assertThat(WafRuleKind.of(id)).isEqualTo(POLICY));
        assertThat(content)
                .hasSize(36)
                .allSatisfy(id -> assertThat(WafRuleKind.of(id)).isEqualTo(CONTENT));
    }

    private static JsonNode read(String path) throws IOException {
        return JsonMapper.builder().build().readTree(Files.readString(Path.of(path)));
    }

    private static List<String> names(JsonNode list) {
        return list.valueStream().map(JsonNode::asString).toList();
    }
}
