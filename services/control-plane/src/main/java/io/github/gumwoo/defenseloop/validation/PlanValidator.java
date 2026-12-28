package io.github.gumwoo.defenseloop.validation;

import com.networknt.schema.Error;
import com.networknt.schema.InputFormat;
import com.networknt.schema.Schema;
import com.networknt.schema.SchemaRegistry;
import com.networknt.schema.dialect.Dialects;
import com.networknt.schema.path.NodePath;
import io.github.gumwoo.defenseloop.contract.AnalysisResult;
import io.github.gumwoo.defenseloop.contract.AnalysisResult.IncidentType;
import io.github.gumwoo.defenseloop.contract.Finding;
import io.github.gumwoo.defenseloop.validation.Violation.Code;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import tools.jackson.core.JacksonException;
import tools.jackson.core.StreamReadFeature;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * 분석 결과가 사건에 적용할 수 있는 대응인지 판정한다. 같은 입력이면 늘 같은 결과를 낸다.
 *
 * <p>분석 결과는 모델이 쓴 신뢰하지 않는 입력이다. 형식을 계약 스키마로 먼저 거르고, 의미는 control-plane이 가진 값({@link ValidationContext})과
 * 대조한다. 규칙과 코드는 docs/design/plan-validation.md에 있다.
 */
public final class PlanValidator {

    private static final String SCHEMA_RESOURCE = "/contracts/analysis-result.schema.json";
    private static final String NAMESPACE = "K8S_NAMESPACE";
    private static final String LOOKUP = "LOOKUP";

    // 같은 키가 두 번 나오면 읽는 쪽마다 다른 값을 고를 수 있어 거절한다.
    private static final JsonMapper JSON = JsonMapper.builder()
            .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .build();

    private final Schema schema = loadSchema();
    private final Map<String, ResponseTemplate> templates;
    private final List<ResponseTemplate> inOrder;

    /** @param allowedTemplates 허용된 템플릿. ID가 겹치면 예외를 던진다. */
    public PlanValidator(Collection<ResponseTemplate> allowedTemplates) {
        this.templates = allowedTemplates.stream()
                .collect(Collectors.toUnmodifiableMap(ResponseTemplate::id, template -> template));
        this.inOrder = List.copyOf(allowedTemplates);
    }

    /**
     * 분석 결과의 templateId로 고를 수 있는 값. 설정에 적힌 순서이고, 순서가 바뀌면 모델의 프롬프트가 달라진다.
     *
     * @param targetKind 대응을 적용할 자산의 종류. 이 종류에 적용할 수 있는 템플릿만 고른다. 대상이 정해지지 않았으면 null이고 거르지 않는다. 템플릿을
     *     고르면 {@link Code#TARGET_MISSING}으로 거절되어 이유가 남는다
     */
    public List<String> choices(String targetKind) {
        return Stream.concat(
                        inOrder.stream()
                                .filter(it -> targetKind == null
                                        || it.targetAssetKinds().contains(targetKind))
                                .map(ResponseTemplate::id),
                        Stream.of(ResponseTemplate.NO_ACTION, ResponseTemplate.MANUAL_REQUIRED))
                .toList();
    }

    public ValidationResult validate(String analysisJson, ValidationContext context) {
        JsonNode root;
        try {
            root = JSON.readTree(analysisJson);
        } catch (JacksonException e) {
            // 예외 메시지에는 입력 일부가 들어가므로 옮기지 않는다.
            return new ValidationResult.Rejected(List.of(new Violation(Code.SCHEMA_INVALID, "")));
        }
        List<Error> errors = schema.validate(root);
        if (!errors.isEmpty()) {
            return new ValidationResult.Rejected(errors.stream()
                    .map(error -> new Violation(Code.SCHEMA_INVALID, pointer(error)))
                    .distinct()
                    .toList());
        }
        AnalysisResult result = JSON.treeToValue(root, AnalysisResult.class);
        List<Violation> violations = check(result, context);
        return violations.isEmpty() ? new ValidationResult.Valid(result) : new ValidationResult.Rejected(violations);
    }

    /**
     * 계약 스키마를 통과한 분석 결과만 읽어 준다. 의미 규칙(근거, 자산, 템플릿)은 보지 않는다.
     *
     * <p>콘솔에 대응안을 보여 줄 때 쓴다. 스키마를 통과하지 못한 원문은 구조로 보여 주지 않는다.
     */
    public Optional<AnalysisResult> parse(String analysisJson) {
        JsonNode root;
        try {
            root = JSON.readTree(analysisJson);
        } catch (JacksonException e) {
            return Optional.empty();
        }
        if (!schema.validate(root).isEmpty()) {
            return Optional.empty();
        }
        return Optional.of(JSON.treeToValue(root, AnalysisResult.class));
    }

    private List<Violation> check(AnalysisResult result, ValidationContext context) {
        List<Violation> violations = new ArrayList<>();
        if (!context.incidentId().equals(result.getIncidentId())) {
            violations.add(new Violation(Code.INCIDENT_MISMATCH, "/incidentId"));
        }
        List<Finding> findings = result.getFindings();
        for (int i = 0; i < findings.size(); i++) {
            List<String> evidenceIds = findings.get(i).getEvidenceIds();
            for (int j = 0; j < evidenceIds.size(); j++) {
                if (!context.providedEvidenceIds().contains(evidenceIds.get(j))) {
                    violations.add(new Violation(Code.EVIDENCE_NOT_PROVIDED, "/findings/" + i + "/evidenceIds/" + j));
                }
            }
        }
        List<String> impactScope = result.getImpactScope();
        for (int i = 0; i < impactScope.size(); i++) {
            if (!context.registeredAssetIds().contains(impactScope.get(i))) {
                violations.add(new Violation(Code.ASSET_NOT_REGISTERED, "/impactScope/" + i));
            }
        }
        // 모델에게는 주지 않는 유형이지만, 스키마를 지키지 않는 모델 서버라면 WAF 사건에도 이렇게 답할 수 있다.
        boolean network = result.getIncidentType() == IncidentType.NETWORK_POLICY_VIOLATION
                && context.target() != null
                && !context.target().kind().equals(NAMESPACE);
        // 대량 조회로 만든 사건도 대상이 WAF라 자산의 종류로는 가릴 수 없다.
        boolean lookup = result.getIncidentType() == IncidentType.LOOKUP_ENUMERATION
                && !context.collectedSources().contains(LOOKUP);
        if (network || lookup) {
            violations.add(new Violation(Code.INCIDENT_TYPE_MISMATCH, "/incidentType"));
        }
        if (ResponseTemplate.MANUAL_REQUIRED.equals(result.getTemplateId())) {
            violations.add(new Violation(Code.MANUAL_REQUIRED_SELECTED, "/templateId"));
            return violations;
        }
        if (ResponseTemplate.NO_ACTION.equals(result.getTemplateId())) {
            violations.add(new Violation(Code.NO_ACTION_SELECTED, "/templateId"));
            return violations;
        }
        checkResponse(result, context, violations);
        return violations;
    }

    /** 대응을 골랐을 때만 보는 규칙. */
    private void checkResponse(AnalysisResult result, ValidationContext context, List<Violation> violations) {
        ResponseTemplate template = templates.get(result.getTemplateId());
        if (template == null) {
            violations.add(new Violation(Code.TEMPLATE_NOT_ALLOWED, "/templateId"));
        }
        if (result.getImpactScope().isEmpty()) {
            violations.add(new Violation(Code.IMPACT_SCOPE_EMPTY, "/impactScope"));
        }
        // 분석 결과의 uncertainty는 보지 않는다. 모델은 같은 로그에 ID만 달라져도 이 값을 바꿨다(ADR-015).
        if (context.logUnclear()) {
            violations.add(new Violation(Code.UNCERTAINTY_HIGH, ""));
        }
        if (context.target() == null) {
            violations.add(new Violation(Code.TARGET_MISSING, ""));
        } else if (template != null
                && !template.targetAssetKinds().contains(context.target().kind())) {
            violations.add(new Violation(Code.TARGET_KIND_NOT_ALLOWED, "/templateId"));
        }
    }

    /**
     * 스키마 오류 위치의 JSON Pointer.
     *
     * <p>계약은 모든 객체에 additionalProperties: false를 두므로 위치에는 계약에 있는 이름과 배열 번호만 나온다. 모르는 필드가 있으면 그 이름 대신 필드가 든
     * 객체의 위치를 쓴다. 빠진 필드는 계약에 있는 이름이라 붙인다.
     */
    private static String pointer(Error error) {
        StringBuilder pointer = new StringBuilder();
        NodePath location = error.getInstanceLocation();
        for (int i = 0; i < location.getNameCount(); i++) {
            pointer.append('/').append(location.getElement(i));
        }
        if ("required".equals(error.getKeyword())) {
            pointer.append('/').append(error.getProperty());
        }
        return pointer.toString();
    }

    private static Schema loadSchema() {
        try (InputStream in = PlanValidator.class.getResourceAsStream(SCHEMA_RESOURCE)) {
            if (in == null) {
                throw new IllegalStateException("missing resource " + SCHEMA_RESOURCE);
            }
            String schema = new String(in.readAllBytes(), StandardCharsets.UTF_8);
            return SchemaRegistry.withDialect(Dialects.getDraft202012()).getSchema(schema, InputFormat.JSON);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }
}
