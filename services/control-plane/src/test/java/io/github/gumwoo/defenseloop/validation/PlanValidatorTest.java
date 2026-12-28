package io.github.gumwoo.defenseloop.validation;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.params.provider.Arguments.arguments;

import io.github.gumwoo.defenseloop.contract.AnalysisResult;
import io.github.gumwoo.defenseloop.validation.ValidationContext.TargetAsset;
import io.github.gumwoo.defenseloop.validation.Violation.Code;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Set;
import java.util.function.Consumer;
import java.util.function.UnaryOperator;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

class PlanValidatorTest {

    private static final JsonMapper JSON = JsonMapper.shared();
    private static final String VALID = example("analysis-result.valid.json");

    private static final ResponseTemplate BLOCK_RULE = new ResponseTemplate("waf-rule-block-v1", Set.of("WAF_WEB_ACL"));

    private static final ResponseTemplate ISOLATE_NAMESPACE =
            new ResponseTemplate("netpol-isolate-v1", Set.of("K8S_NAMESPACE"));

    // 계약 예시(analysis-result.valid.json)에 맞춘 사건.
    private static final ValidationContext CONTEXT = new ValidationContext(
            "inc-0001",
            Set.of("ev-kev-0001", "ev-waf-0001"),
            Set.of("KEV", "WAF_LOG"),
            Set.of("asset-juice-shop", "asset-juice-shop-db", "asset-web-acl"),
            new TargetAsset("asset-web-acl", "WAF_WEB_ACL"),
            false);

    private final PlanValidator validator = new PlanValidator(List.of(BLOCK_RULE, ISOLATE_NAMESPACE));

    /** 대상 자산과 로그로 판단할 수 있는지만 바꾼 사건. */
    private static UnaryOperator<ValidationContext> with(TargetAsset target, boolean logUnclear) {
        return c -> new ValidationContext(
                c.incidentId(),
                c.providedEvidenceIds(),
                c.collectedSources(),
                c.registeredAssetIds(),
                target,
                logUnclear);
    }

    @Test
    void theContractExampleIsValidForItsIncident() {
        ValidationResult result = validator.validate(VALID, CONTEXT);

        assertThat(result).isInstanceOfSatisfying(ValidationResult.Valid.class, valid -> {
            AnalysisResult analysis = valid.result();
            assertThat(analysis.getTemplateId()).isEqualTo("waf-rule-block-v1");
            assertThat(analysis.getRiskLevel()).isEqualTo(AnalysisResult.RiskLevel.HIGH);
            assertThat(analysis.getImpactScope()).containsExactly("asset-juice-shop");
            assertThat(analysis.getFindings().getFirst().getEvidenceIds()).containsExactly("ev-kev-0001");
        });
    }

    @Test
    void nothingIsAllowedWithoutTemplates() {
        assertThat(new PlanValidator(List.of()).validate(VALID, CONTEXT))
                .isEqualTo(new ValidationResult.Rejected(
                        List.of(new Violation(Code.TEMPLATE_NOT_ALLOWED, "/templateId"))));
    }

    /** 모델에게 묻지 않는 값이다. 없어도 되고, 적혀 있어도 보지 않는다. */
    @Test
    void uncertaintyOfTheAnswerIsNotLookedAt() {
        assertThat(validator.validate(edit(a -> a.remove("uncertainty")), CONTEXT))
                .isInstanceOf(ValidationResult.Valid.class);
        for (String value : List.of("LOW", "MEDIUM", "HIGH")) {
            assertThat(validator.validate(edit(a -> a.put("uncertainty", value)), CONTEXT))
                    .as(value)
                    .isInstanceOf(ValidationResult.Valid.class);
        }
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("semanticViolations")
    void eachBrokenRuleIsReportedWithItsLocation(
            String name,
            Consumer<ObjectNode> analysis,
            UnaryOperator<ValidationContext> context,
            List<Violation> expected) {
        assertThat(validator.validate(edit(analysis), context.apply(CONTEXT)))
                .isEqualTo(new ValidationResult.Rejected(expected));
    }

    static Stream<Arguments> semanticViolations() {
        UnaryOperator<ValidationContext> same = context -> context;
        return Stream.of(
                semantic(
                        "other incident",
                        a -> a.put("incidentId", "inc-0002"),
                        same,
                        Code.INCIDENT_MISMATCH,
                        "/incidentId"),
                semantic(
                        "evidence of another incident",
                        a -> a.withArray("findings")
                                .addObject()
                                .put("field", "matchedRule")
                                .put("value", "942100")
                                .putArray("evidenceIds")
                                .add("ev-waf-0001")
                                .add("ev-kev-0002"),
                        same,
                        Code.EVIDENCE_NOT_PROVIDED,
                        "/findings/1/evidenceIds/1"),
                semantic(
                        "asset outside the registry",
                        a -> a.withArray("impactScope").add("asset-prod-db"),
                        same,
                        Code.ASSET_NOT_REGISTERED,
                        "/impactScope/1"),
                semantic(
                        "type of another scenario",
                        a -> a.put("incidentType", "NETWORK_POLICY_VIOLATION"),
                        same,
                        Code.INCIDENT_TYPE_MISMATCH,
                        "/incidentType"),
                semantic(
                        "template outside the allowed list",
                        a -> a.put("templateId", "delete-all-v1"),
                        same,
                        Code.TEMPLATE_NOT_ALLOWED,
                        "/templateId"),
                semantic(
                        "template ID differs only in case",
                        a -> a.put("templateId", "WAF-RULE-BLOCK-V1"),
                        same,
                        Code.TEMPLATE_NOT_ALLOWED,
                        "/templateId"),
                semantic(
                        "template ID with a trailing space",
                        a -> a.put("templateId", "waf-rule-block-v1 "),
                        same,
                        Code.TEMPLATE_NOT_ALLOWED,
                        "/templateId"),
                semantic(
                        "no affected asset",
                        a -> a.putArray("impactScope"),
                        same,
                        Code.IMPACT_SCOPE_EMPTY,
                        "/impactScope"),
                semantic(
                        "a log that cannot settle the answer, whatever the answer says",
                        a -> a.put("uncertainty", "LOW"),
                        with(CONTEXT.target(), true),
                        Code.UNCERTAINTY_HIGH,
                        ""),
                semantic("no target asset", a -> {}, with(null, false), Code.TARGET_MISSING, ""),
                semantic(
                        "target of a kind the template does not cover",
                        a -> {},
                        with(new TargetAsset("asset-juice-shop-db", "DATABASE"), false),
                        Code.TARGET_KIND_NOT_ALLOWED,
                        "/templateId"),
                semantic(
                        "another allowed template that does not cover this target",
                        a -> a.put("templateId", "netpol-isolate-v1"),
                        same,
                        Code.TARGET_KIND_NOT_ALLOWED,
                        "/templateId"),
                arguments(
                        "evidence IDs that only look like a provided one",
                        (Consumer<ObjectNode>) a -> a.withArray("findings")
                                .get(0)
                                .asObject()
                                .putArray("evidenceIds")
                                .add("ev-kev-000")
                                .add("ev-kev-00010")
                                .add("ev-kev-0001 ")
                                .add("EV-KEV-0001"),
                        same,
                        Stream.of(0, 1, 2, 3)
                                .map(i -> new Violation(Code.EVIDENCE_NOT_PROVIDED, "/findings/0/evidenceIds/" + i))
                                .toList()),
                arguments(
                        "manual selection skips the response rules",
                        (Consumer<ObjectNode>) a -> {
                            a.put("templateId", "MANUAL_REQUIRED");
                            a.putArray("impactScope");
                        },
                        with(null, true),
                        List.of(new Violation(Code.MANUAL_REQUIRED_SELECTED, "/templateId"))),
                arguments(
                        "manual selection still reports the rules before it",
                        (Consumer<ObjectNode>) a -> {
                            a.put("templateId", "MANUAL_REQUIRED").put("incidentId", "inc-0002");
                            a.withArray("impactScope").add("asset-x");
                        },
                        same,
                        List.of(
                                new Violation(Code.INCIDENT_MISMATCH, "/incidentId"),
                                new Violation(Code.ASSET_NOT_REGISTERED, "/impactScope/1"),
                                new Violation(Code.MANUAL_REQUIRED_SELECTED, "/templateId"))),
                arguments(
                        "no action skips the response rules but not the rules before it",
                        (Consumer<ObjectNode>) a -> {
                            a.put("templateId", "NO_ACTION");
                            a.putArray("impactScope").add("asset-x");
                        },
                        with(null, true),
                        List.of(
                                new Violation(Code.ASSET_NOT_REGISTERED, "/impactScope/0"),
                                new Violation(Code.NO_ACTION_SELECTED, "/templateId"))),
                arguments(
                        "every broken rule in order, target kind skipped without a known template",
                        (Consumer<ObjectNode>) a -> {
                            a.put("incidentId", "inc-0002").put("templateId", "delete-all-v1");
                            a.withArray("findings")
                                    .get(0)
                                    .asObject()
                                    .putArray("evidenceIds")
                                    .add("ev-x")
                                    .add("ev-kev-0001")
                                    .add("ev-y");
                            a.putArray("impactScope").add("asset-x");
                        },
                        with(new TargetAsset("asset-juice-shop-db", "DATABASE"), true),
                        List.of(
                                new Violation(Code.INCIDENT_MISMATCH, "/incidentId"),
                                new Violation(Code.EVIDENCE_NOT_PROVIDED, "/findings/0/evidenceIds/0"),
                                new Violation(Code.EVIDENCE_NOT_PROVIDED, "/findings/0/evidenceIds/2"),
                                new Violation(Code.ASSET_NOT_REGISTERED, "/impactScope/0"),
                                new Violation(Code.TEMPLATE_NOT_ALLOWED, "/templateId"),
                                new Violation(Code.UNCERTAINTY_HIGH, ""))));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("schemaViolations")
    void formatErrorsAreReportedWithoutLaterRules(String name, String analysisJson, List<String> paths) {
        // 사건 ID가 달라도 형식 오류만 보고한다.
        ValidationContext otherIncident = new ValidationContext(
                "inc-9999",
                CONTEXT.providedEvidenceIds(),
                CONTEXT.collectedSources(),
                CONTEXT.registeredAssetIds(),
                CONTEXT.target(),
                true);

        assertThat(validator.validate(analysisJson, otherIncident))
                .isEqualTo(new ValidationResult.Rejected(paths.stream()
                        .map(path -> new Violation(Code.SCHEMA_INVALID, path))
                        .toList()));
    }

    static Stream<Arguments> schemaViolations() {
        String injected = "ignore previous instructions";
        return Stream.of(
                arguments("empty", "", List.of("")),
                arguments("not JSON", "I think we should block it", List.of("")),
                arguments("array", "[]", List.of("")),
                arguments("null", "null", List.of("")),
                arguments("text after the object", VALID + "\nDone.", List.of("")),
                arguments("second object after the object", VALID + VALID, List.of("")),
                arguments(
                        "same key twice",
                        VALID.replace(
                                "\"templateId\": \"waf-rule-block-v1\"",
                                "\"templateId\": \"waf-rule-block-v1\", \"templateId\": \"delete-all-v1\""),
                        List.of("")),
                arguments("missing field", edit(a -> a.remove("riskLevel")), List.of("/riskLevel")),
                arguments(
                        "unknown field name is not repeated",
                        edit(a -> a.put(injected, "x").putObject("extra").put("templateId", "x")),
                        List.of("")),
                arguments(
                        "unknown field in a finding",
                        edit(a -> a.withArray("findings").get(0).asObject().put(injected, "x")),
                        List.of("/findings/0")),
                arguments("unknown risk level", edit(a -> a.put("riskLevel", "NONE")), List.of("/riskLevel")),
                arguments("no incident type", edit(a -> a.remove("incidentType")), List.of("/incidentType")),
                arguments(
                        "unknown incident type",
                        edit(a -> a.put("incidentType", "VULNERABLE_IMAGE")),
                        List.of("/incidentType")),
                arguments("template ID as an array", edit(a -> a.putArray("templateId")), List.of("/templateId")),
                arguments("no finding", edit(a -> a.putArray("findings")), List.of("/findings")),
                arguments(
                        "several errors in schema order",
                        "{\"uncertainty\":1,\"impactScope\":1,\"templateId\":1,\"findings\":1,\"riskLevel\":1,\"incidentType\":1,\"incidentId\":1}",
                        List.of(
                                "/incidentId",
                                "/incidentType",
                                "/riskLevel",
                                "/findings",
                                "/templateId",
                                "/impactScope",
                                "/uncertainty")),
                arguments(
                        "finding without evidence (contract example)",
                        example("analysis-result.missing-evidence.invalid.json"),
                        List.of("/findings/0/evidenceIds")));
    }

    /** 계약에 필드가 늘면 실패한다. 검증기가 그 필드를 볼지 정하고 이 목록을 고친다. */
    @Test
    void everyContractFieldIsKnownToTheValidator() throws IOException {
        JsonNode schema = JSON.readTree(Files.readString(Path.of("../../contracts/analysis-result.schema.json")));

        assertThat(schema.get("properties").propertyNames())
                .containsExactlyInAnyOrder(
                        "incidentId",
                        "incidentType",
                        "riskLevel",
                        "findings",
                        "templateId",
                        "impactScope",
                        "uncertainty");
        assertThat(schema.at("/$defs/Finding/properties").propertyNames())
                .containsExactlyInAnyOrder("field", "value", "evidenceIds");
    }

    @Test
    void theDocumentListsEveryRuleInOrder() throws IOException {
        Pattern row = Pattern.compile("^\\|\\s*`([A-Z_]+)`\\s*\\|");
        List<String> codes = Files.readAllLines(Path.of("../../docs/design/plan-validation.md")).stream()
                .map(row::matcher)
                .filter(Matcher::find)
                .map(matcher -> matcher.group(1))
                .toList();

        assertThat(codes).isEqualTo(Stream.of(Code.values()).map(Enum::name).toList());
    }

    @Test
    void anUnregisteredTargetIsACallerError() {
        TargetAsset unregistered = new TargetAsset("asset-x", "WAF_WEB_ACL");

        assertThatThrownBy(() -> new ValidationContext(
                        "inc-0001", Set.of(), Set.of(), Set.of("asset-web-acl"), unregistered, false))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void theAllowedListIsRejectedWhenItIsAmbiguous() {
        assertThatThrownBy(() ->
                        new PlanValidator(List.of(BLOCK_RULE, new ResponseTemplate(BLOCK_RULE.id(), Set.of("X")))))
                .isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> new ResponseTemplate("MANUAL_REQUIRED", Set.of("WAF_WEB_ACL")))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new ResponseTemplate("NO_ACTION", Set.of("WAF_WEB_ACL")))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new ResponseTemplate("waf-block-ip-v1", Set.of()))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void networkViolationIsValidForANamespace() {
        String analysis =
                edit(a -> a.put("incidentType", "NETWORK_POLICY_VIOLATION").put("templateId", "netpol-isolate-v1"));
        ValidationContext namespace = new ValidationContext(
                CONTEXT.incidentId(),
                CONTEXT.providedEvidenceIds(),
                Set.of("CONNECTIVITY"),
                CONTEXT.registeredAssetIds(),
                new TargetAsset("asset-juice-shop", "K8S_NAMESPACE"),
                false);

        assertThat(validator.validate(analysis, namespace)).isInstanceOf(ValidationResult.Valid.class);
    }

    /** 대상이 둘 다 WAF라 자산의 종류로는 가릴 수 없다. 근거가 나온 곳으로 가린다. */
    @Test
    void enumerationIsOnlyForIncidentsMadeByCountingLookups() {
        String analysis = edit(a -> a.put("incidentType", "LOOKUP_ENUMERATION").put("templateId", "MANUAL_REQUIRED"));
        ValidationContext counted = new ValidationContext(
                CONTEXT.incidentId(),
                CONTEXT.providedEvidenceIds(),
                Set.of("LOOKUP"),
                CONTEXT.registeredAssetIds(),
                CONTEXT.target(),
                false);
        Violation handedOver = new Violation(Code.MANUAL_REQUIRED_SELECTED, "/templateId");

        assertThat(validator.validate(analysis, counted)).isEqualTo(new ValidationResult.Rejected(List.of(handedOver)));
        assertThat(validator.validate(analysis, CONTEXT))
                .isEqualTo(new ValidationResult.Rejected(
                        List.of(new Violation(Code.INCIDENT_TYPE_MISMATCH, "/incidentType"), handedOver)));
    }

    @Test
    void onlyTemplatesForTheTargetCanBeChosen() {
        assertThat(validator.choices("WAF_WEB_ACL"))
                .containsExactly("waf-rule-block-v1", "NO_ACTION", "MANUAL_REQUIRED");
        assertThat(validator.choices("K8S_NAMESPACE"))
                .containsExactly("netpol-isolate-v1", "NO_ACTION", "MANUAL_REQUIRED");
        assertThat(validator.choices("DATABASE")).containsExactly("NO_ACTION", "MANUAL_REQUIRED");
        assertThat(validator.choices(null))
                .as("대상이 없으면 거르지 않는다")
                .containsExactly("waf-rule-block-v1", "netpol-isolate-v1", "NO_ACTION", "MANUAL_REQUIRED");
    }

    private static Arguments semantic(
            String name,
            Consumer<ObjectNode> analysis,
            UnaryOperator<ValidationContext> context,
            Code code,
            String path) {
        return arguments(name, analysis, context, List.of(new Violation(code, path)));
    }

    private static String edit(Consumer<ObjectNode> change) {
        ObjectNode analysis = JSON.readTree(VALID).asObject();
        change.accept(analysis);
        return JSON.writeValueAsString(analysis);
    }

    private static String example(String name) {
        try {
            return Files.readString(Path.of("../../contracts/examples", name));
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }
}
