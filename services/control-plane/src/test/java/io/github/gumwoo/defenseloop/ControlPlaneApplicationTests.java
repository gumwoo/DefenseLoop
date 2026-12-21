package io.github.gumwoo.defenseloop;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.gumwoo.defenseloop.validation.PlanValidator;
import io.github.gumwoo.defenseloop.validation.ValidationContext;
import io.github.gumwoo.defenseloop.validation.ValidationContext.TargetAsset;
import io.github.gumwoo.defenseloop.validation.ValidationResult;
import io.github.gumwoo.defenseloop.validation.Violation;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;

@Import(TestcontainersConfiguration.class)
@SpringBootTest
class ControlPlaneApplicationTests {

    // actuator도 같은 타입의 빈을 갖고 있어 이름으로 고른다.
    @Autowired
    @Qualifier("requestMappingHandlerMapping")
    RequestMappingHandlerMapping mappings;

    @Autowired
    PlanValidator validator;

    @Test
    void contextLoads() {}

    /** 로그인이 없으므로, 승인자 ID를 설정하지 않으면 승인 API가 없어야 한다. */
    @Test
    void approvalApiIsOffByDefault() {
        assertThat(mappings.getHandlerMethods().keySet().toString())
                .contains("/api/incidents/events")
                .doesNotContain("response-plans");
    }

    /** 허용 템플릿을 설정하지 않으면 어떤 대응도 통과하지 않아야 한다. */
    @Test
    void noTemplateIsAllowedByDefault() throws IOException {
        String analysis = Files.readString(Path.of("../../contracts/examples/analysis-result.valid.json"));
        ValidationContext context = new ValidationContext(
                "inc-0001",
                Set.of("ev-kev-0001"),
                Set.of("asset-juice-shop", "asset-acl"),
                new TargetAsset("asset-acl", "WAF_WEB_ACL"));

        assertThat(validator.validate(analysis, context))
                .isEqualTo(new ValidationResult.Rejected(
                        List.of(new Violation(Violation.Code.TEMPLATE_NOT_ALLOWED, "/templateId"))));
    }
}
