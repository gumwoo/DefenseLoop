package io.github.gumwoo.defenseloop.auth;

import java.util.List;
import java.util.regex.Pattern;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;
import org.springframework.util.Assert;

/**
 * @param consoleHost 콘솔을 여는 호스트 이름. 다른 이름으로 온 요청은 거절한다.
 * @param accounts 로그인할 수 있는 계정. 설정이 없으면 비어 있고, 그러면 아무도 로그인할 수 없다.
 */
@ConfigurationProperties("defenseloop.auth")
record AuthProperties(String consoleHost, @DefaultValue List<Account> accounts) {

    AuthProperties {
        Assert.hasText(consoleHost, "defenseloop.auth.console-host must not be blank");
    }

    /**
     * @param id 감사 로그의 actor에 "user:<id>"로 남는다. 콜론을 막아 "system:..."과 섞이지 않게 한다.
     * @param passwordHash just console-login이 만든 값. salt 16바이트와 PBKDF2 결과 32바이트를 이은 16진수다.
     */
    record Account(String id, String passwordHash, Role role) {

        private static final Pattern ID = Pattern.compile("[a-z][a-z0-9-]{0,31}");
        private static final Pattern HASH = Pattern.compile("[0-9a-f]{96}");

        Account {
            Assert.isTrue(
                    id != null && ID.matcher(id).matches(), "account id must be lowercase letters, digits and hyphens");
            // 값을 메시지에 넣지 않는다. 해시 대신 비밀번호를 넣은 실수라면 로그에 남는다.
            Assert.isTrue(
                    passwordHash != null && HASH.matcher(passwordHash).matches(),
                    "password-hash of account '" + id + "' must be the value printed by 'just console-login'");
            Assert.notNull(role, "role of account '" + id + "' is required");
        }
    }
}
