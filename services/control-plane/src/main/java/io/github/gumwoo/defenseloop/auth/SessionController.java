package io.github.gumwoo.defenseloop.auth;

import com.fasterxml.jackson.annotation.JsonInclude;
import jakarta.validation.constraints.NotNull;
import java.util.Arrays;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/** 로그인 상태. 로그인(POST)과 로그아웃(DELETE)은 같은 주소에서 Spring Security 필터가 받는다. */
@RestController
@ConditionalOnProperty(name = "defenseloop.role", havingValue = "control-plane", matchIfMissing = true)
class SessionController {

    /** @param user 로그인하지 않았으면 없다. API 문서와 콘솔 타입이 생략 가능으로 적으므로 null로 보내지 않는다. */
    @JsonInclude(JsonInclude.Include.NON_NULL)
    record Session(User user, @NotNull Csrf csrf) {}

    record User(@NotNull String id, @NotNull Role role) {}

    /** 상태를 바꾸는 요청은 token을 header 이름으로 보낸다. 로그인하고 나면 바뀌므로 다시 받는다. */
    record Csrf(@NotNull String header, @NotNull String token) {}

    @GetMapping(AuthConfiguration.SESSION_PATH)
    Session session(Authentication authentication, CsrfToken csrf) {
        return new Session(
                authentication == null ? null : new User(authentication.getName(), roleOf(authentication)),
                new Csrf(csrf.getHeaderName(), csrf.getToken()));
    }

    private static Role roleOf(Authentication authentication) {
        // 권한에는 역할 말고도 인증 수단(FACTOR_PASSWORD)이 들어 있다.
        return Arrays.stream(Role.values())
                .filter(role -> authentication.getAuthorities().stream()
                        .anyMatch(authority -> ("ROLE_" + role.name()).equals(authority.getAuthority())))
                .findFirst()
                .orElseThrow();
    }
}
