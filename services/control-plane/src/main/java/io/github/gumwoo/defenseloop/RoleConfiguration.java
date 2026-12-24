package io.github.gumwoo.defenseloop;

import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import org.springframework.beans.factory.config.BeanFactoryPostProcessor;
import org.springframework.boot.cloud.CloudPlatform;
import org.springframework.boot.context.properties.source.ConfigurationPropertyName;
import org.springframework.boot.context.properties.source.ConfigurationPropertySources;
import org.springframework.boot.context.properties.source.ConfigurationPropertyState;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.Environment;
import org.springframework.util.Assert;

/**
 * 이 프로세스가 맡은 역할(defenseloop.role)에 맞지 않는 설정이 있으면 시작하지 않는다. 규칙은 docs/design/process-roles.md.
 *
 * <p>역할이 없으면 프로세스 하나가 모든 일을 한다. 이 PC에서 띄울 때와 테스트가 그렇게 쓴다.
 */
@Configuration(proxyBeanMethods = false)
class RoleConfiguration {

    private static final String ROLE = "defenseloop.role";

    private static final String AGENT = "defenseloop.analysis.agent.url";
    private static final String RULES = "defenseloop.analysis.rules.enabled";
    private static final String ACCOUNTS = "defenseloop.auth.accounts";
    private static final String COLLECTOR = "defenseloop.collector.enabled";
    private static final String DETECTION = "defenseloop.detection.enabled";
    private static final String EXECUTION = "defenseloop.execution";
    private static final String WAF_LOGS = "defenseloop.waflog";

    /** 역할을 가르는 설정. EXECUTION, WAF_LOGS, ACCOUNTS는 묶음이고 토큰이나 비밀번호 해시가 들어 있어서, 아래에 값이 하나라도 있으면 있는 것으로 본다. */
    private static final Set<String> SETTINGS =
            Set.of(AGENT, RULES, ACCOUNTS, COLLECTOR, DETECTION, EXECUTION, WAF_LOGS);

    /**
     * @param required 없으면 할 일이 없어지는 설정
     * @param optional 있어도 되는 설정. 어느 쪽에도 없는 설정은 거절한다
     */
    private record Role(Set<String> required, Set<String> optional) {}

    /** 어댑터를 켜는 설정. 토큰만 있고 이것이 없으면 어댑터가 생기지 않아, 실행기가 아무 작업도 가져가지 않은 채 떠 있게 된다. */
    private static final Map<String, List<String>> ADAPTERS = Map.of(
            EXECUTION, List.of(EXECUTION + ".coraza.asset-id", EXECUTION + ".aws-waf.asset-id"),
            WAF_LOGS, List.of(WAF_LOGS + ".coraza.asset-id", WAF_LOGS + ".aws-waf.asset-id"));

    private static final Map<String, Role> ROLES = Map.of(
            "control-plane", new Role(Set.of(), Set.of(AGENT, RULES, ACCOUNTS)),
            "log-collector", new Role(Set.of(DETECTION, WAF_LOGS), Set.of()),
            "vulnerability-collector", new Role(Set.of(COLLECTOR), Set.of()),
            "waf-executor", new Role(Set.of(EXECUTION, WAF_LOGS), Set.of()));

    /** 다른 빈을 만들기 전에 본다. DB에 붙거나 작업을 가져간 뒤에 멈추지 않게 한다. */
    @Bean
    static BeanFactoryPostProcessor roleSettings(Environment environment) {
        return beans -> check(environment);
    }

    private static void check(Environment environment) {
        String name = environment.getProperty(ROLE);
        if (name == null) {
            // 클러스터에서 역할을 빠뜨리면 한 Pod가 콘솔 API와 정책 변경을 함께 하게 된다.
            Assert.state(
                    !CloudPlatform.KUBERNETES.isActive(environment), ROLE + " is required when running on Kubernetes");
            return;
        }
        Role role = ROLES.get(name);
        Assert.state(role != null, () -> ROLE + " must be one of " + new TreeSet<>(ROLES.keySet()) + ": " + name);
        for (String setting : new TreeSet<>(SETTINGS)) {
            if (role.required().contains(setting)) {
                List<String> anyOf = ADAPTERS.getOrDefault(setting, List.of(setting));
                Assert.state(
                        anyOf.stream().anyMatch(it -> isOn(environment, it)),
                        () -> name + " needs " + String.join(" or ", anyOf));
            } else if (!role.optional().contains(setting)) {
                Assert.state(!isSet(environment, setting), () -> name + " must not have " + setting);
            }
        }
    }

    /** 이 설정으로 켜지는 빈이 생기는지. @ConditionalOnProperty와 같은 기준이다. 값은 메시지에 넣지 않는다. */
    private static boolean isOn(Environment environment, String setting) {
        String value = environment.getProperty(setting);
        return value != null && !"false".equalsIgnoreCase(value);
    }

    /** 이 설정이나 그 아래에 값이 하나라도 있는지. */
    private static boolean isSet(Environment environment, String setting) {
        if (isOn(environment, setting)) {
            return true;
        }
        // 묶음 이름에 false를 주어도 그 아래에 값이 있으면 있는 것이다.
        ConfigurationPropertyName name = ConfigurationPropertyName.of(setting);
        for (var source : ConfigurationPropertySources.get(environment)) {
            if (source.containsDescendantOf(name) == ConfigurationPropertyState.PRESENT) {
                return true;
            }
        }
        return false;
    }
}
