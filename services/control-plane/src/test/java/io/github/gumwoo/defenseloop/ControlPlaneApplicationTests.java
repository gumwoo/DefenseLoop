package io.github.gumwoo.defenseloop;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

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
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.core.env.Environment;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;

@Import(TestcontainersConfiguration.class)
@SpringBootTest
class ControlPlaneApplicationTests {

    @Autowired
    UserDetailsService accounts;

    @Autowired
    Environment environment;

    @Autowired
    PlanValidator validator;

    @Test
    void contextLoads() {}

    /** 계정을 설정하지 않으면 아무도 로그인할 수 없어야 한다. "user"는 Spring Boot가 비밀번호를 로그에 찍고 만드는 기본 계정이다. */
    @Test
    void thereAreNoAccountsByDefault() {
        for (String id : List.of("user", "operator", "auditor")) {
            assertThatThrownBy(() -> accounts.loadUserByUsername(id))
                    .as(id)
                    .isInstanceOf(UsernameNotFoundException.class);
        }
    }

    /** 켜지면 X-Forwarded-Host가 콘솔 주소 검사에 쓰인다. Kubernetes에서는 Spring Boot가 기본으로 켠다. */
    @Test
    void forwardedHeadersAreIgnored() {
        assertThat(environment.getProperty("server.forward-headers-strategy")).isEqualTo("none");
    }

    /** 저장소의 허용 템플릿(policies/)은 프로필과 상관없이 적용되고, WAF 정책에만 쓸 수 있다. */
    @Test
    void templatesOfTheRepositoryAreAllowedOnlyForAWaf() throws IOException {
        String analysis = Files.readString(Path.of("../../contracts/examples/analysis-result.valid.json"));

        assertThat(validator.validate(analysis, target("WAF_WEB_ACL"))).isInstanceOf(ValidationResult.Valid.class);
        assertThat(validator.validate(analysis, target("WEB_APP")))
                .isEqualTo(new ValidationResult.Rejected(
                        List.of(new Violation(Violation.Code.TARGET_KIND_NOT_ALLOWED, "/templateId"))));
    }

    private static ValidationContext target(String kind) {
        return new ValidationContext(
                "inc-0001",
                Set.of("ev-kev-0001"),
                Set.of("KEV"),
                Set.of("asset-juice-shop", "asset-acl"),
                new TargetAsset("asset-acl", kind),
                false);
    }
}
