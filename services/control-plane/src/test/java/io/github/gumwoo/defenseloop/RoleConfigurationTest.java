package io.github.gumwoo.defenseloop;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.convert.ApplicationConversionService;
import org.springframework.boot.flyway.autoconfigure.FlywayMigrationStrategy;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.core.env.StandardEnvironment;
import org.springframework.core.env.SystemEnvironmentPropertySource;

/** 역할마다 갖지 않아야 할 설정이 있으면 시작하지 않는지 본다. */
class RoleConfigurationTest {

    private static final String RULES = "defenseloop.analysis.rules.enabled=true";
    private static final String AGENT = "defenseloop.analysis.agent.url=http://127.0.0.1:8091";
    private static final String ACCOUNT = "defenseloop.auth.accounts[0].id=operator";
    private static final String COLLECTOR = "defenseloop.collector.enabled=true";
    private static final String DETECTION = "defenseloop.detection.enabled=true";
    private static final String EXECUTION = "defenseloop.execution.coraza.asset-id=asset-coraza-crs";
    private static final String WAF_LOGS = "defenseloop.waflog.coraza.asset-id=asset-coraza-crs";
    private static final String CONNECTIVITY = "defenseloop.connectivity.asset-id=asset-shop";
    private static final String NETWORK_POLICY = "defenseloop.network-policy.asset-id=asset-shop";
    private static final String PROBE = "defenseloop.connectivity.probes.web=http://web.shop:9090";

    private static final Map<String, List<String>> ALLOWED = Map.of(
            "control-plane", List.of(AGENT, RULES, ACCOUNT),
            "log-collector", List.of(DETECTION, WAF_LOGS),
            "vulnerability-collector", List.of(COLLECTOR),
            "waf-executor", List.of(EXECUTION, WAF_LOGS),
            "network-policy-executor", List.of(NETWORK_POLICY, CONNECTIVITY));

    private final ApplicationContextRunner context = new ApplicationContextRunner()
            .withInitializer(app -> app.getBeanFactory().setConversionService(new ApplicationConversionService()))
            .withUserConfiguration(RoleConfiguration.class);

    @ParameterizedTest
    @ValueSource(
            strings = {
                "control-plane",
                "log-collector",
                "vulnerability-collector",
                "waf-executor",
                "network-policy-executor"
            })
    void startsWithTheSettingsOfTheRole(String role) {
        with(role, ALLOWED.get(role))
                .run(app -> assertThat(app).hasNotFailed().hasSingleBean(FlywayMigrationStrategy.class));
    }

    static Stream<Arguments> settingsOfAnotherRole() {
        return Stream.of(
                Arguments.of("control-plane", "defenseloop.execution", EXECUTION),
                Arguments.of("control-plane", "defenseloop.waflog", WAF_LOGS),
                Arguments.of("control-plane", "defenseloop.detection.enabled", DETECTION),
                Arguments.of("control-plane", "defenseloop.collector.enabled", COLLECTOR),
                Arguments.of("control-plane", "defenseloop.connectivity", CONNECTIVITY),
                Arguments.of("log-collector", "defenseloop.execution", EXECUTION),
                Arguments.of("log-collector", "defenseloop.analysis.agent.url", AGENT),
                Arguments.of("log-collector", "defenseloop.analysis.rules.enabled", RULES),
                Arguments.of("log-collector", "defenseloop.auth.accounts", ACCOUNT),
                Arguments.of("log-collector", "defenseloop.collector.enabled", COLLECTOR),
                Arguments.of("vulnerability-collector", "defenseloop.execution", EXECUTION),
                Arguments.of("vulnerability-collector", "defenseloop.waflog", WAF_LOGS),
                Arguments.of("vulnerability-collector", "defenseloop.detection.enabled", DETECTION),
                Arguments.of("vulnerability-collector", "defenseloop.analysis.agent.url", AGENT),
                Arguments.of("vulnerability-collector", "defenseloop.analysis.rules.enabled", RULES),
                Arguments.of("vulnerability-collector", "defenseloop.auth.accounts", ACCOUNT),
                Arguments.of("vulnerability-collector", "defenseloop.connectivity", CONNECTIVITY),
                Arguments.of("waf-executor", "defenseloop.detection.enabled", DETECTION),
                Arguments.of("waf-executor", "defenseloop.analysis.agent.url", AGENT),
                Arguments.of("waf-executor", "defenseloop.analysis.rules.enabled", RULES),
                Arguments.of("waf-executor", "defenseloop.auth.accounts", ACCOUNT),
                Arguments.of("waf-executor", "defenseloop.collector.enabled", COLLECTOR),
                Arguments.of("waf-executor", "defenseloop.connectivity", PROBE),
                Arguments.of("control-plane", "defenseloop.network-policy", NETWORK_POLICY),
                Arguments.of("log-collector", "defenseloop.network-policy", NETWORK_POLICY),
                Arguments.of("vulnerability-collector", "defenseloop.network-policy", NETWORK_POLICY),
                Arguments.of(
                        "waf-executor", "defenseloop.network-policy", "defenseloop.network-policy.token=test-token"),
                Arguments.of("network-policy-executor", "defenseloop.execution", EXECUTION),
                Arguments.of("network-policy-executor", "defenseloop.waflog", WAF_LOGS),
                Arguments.of("network-policy-executor", "defenseloop.detection.enabled", DETECTION),
                Arguments.of("network-policy-executor", "defenseloop.analysis.agent.url", AGENT),
                Arguments.of("network-policy-executor", "defenseloop.analysis.rules.enabled", RULES),
                Arguments.of("network-policy-executor", "defenseloop.auth.accounts", ACCOUNT),
                Arguments.of("network-policy-executor", "defenseloop.collector.enabled", COLLECTOR));
    }

    @ParameterizedTest(name = "{0}: {1}")
    @MethodSource("settingsOfAnotherRole")
    void doesNotStartWithASettingOfAnotherRole(String role, String setting, String property) {
        with(role, ALLOWED.get(role))
                .withPropertyValues(property)
                .run(app -> assertThat(app).getFailure().hasMessage(role + " must not have " + setting));
    }

    /** 어댑터를 켜는 값(asset-id)이 없어도 토큰만으로 거절한다. 토큰 값은 메시지에 넣지 않는다. */
    @Test
    void doesNotStartWithATokenOfAnotherRoleInTheEnvironment() {
        with("control-plane", List.of())
                .withInitializer(app -> app.getEnvironment()
                        .getPropertySources()
                        .addLast(new SystemEnvironmentPropertySource(
                                "test-" + StandardEnvironment.SYSTEM_ENVIRONMENT_PROPERTY_SOURCE_NAME,
                                Map.of("DEFENSELOOP_EXECUTION_CORAZA_TOKEN", "test-token"))))
                .run(app -> assertThat(app)
                        .getFailure()
                        .hasMessage("control-plane must not have defenseloop.execution")
                        .hasMessageNotContaining("test-token"));
    }

    /** 묶음 이름에 false를 주어 검사를 지나가지 못한다. */
    @Test
    void doesNotStartWithATokenUnderAGroupThatIsTurnedOff() {
        with("control-plane", List.of("defenseloop.execution=false", "defenseloop.execution.coraza.token=test-token"))
                .run(app ->
                        assertThat(app).getFailure().hasMessage("control-plane must not have defenseloop.execution"));
    }

    /** 토큰만으로는 어댑터가 생기지 않는다. 그대로 뜨면 작업을 하나도 가져가지 않는다. */
    @Test
    void executorNeedsAnAdapterAndNotOnlyAToken() {
        with("waf-executor", List.of("defenseloop.execution.coraza.token=test-token", WAF_LOGS))
                .run(app -> assertThat(app)
                        .getFailure()
                        .hasMessage("waf-executor needs defenseloop.execution.coraza.asset-id"
                                + " or defenseloop.execution.aws-waf.asset-id"));
        with(
                        "waf-executor",
                        List.of(
                                "defenseloop.execution.aws-waf.asset-id=asset-aws-waf",
                                "defenseloop.waflog.aws-waf.asset-id=asset-aws-waf"))
                .run(app -> assertThat(app).hasNotFailed());
    }

    /** 통신 시험은 없어도 되지만, 프로브만 적고 켜는 값을 빠뜨리면 시험하지 않는 채로 조용히 뜬다. */
    @Test
    void logCollectorMayTestConnectionsButNotHalfConfigured() {
        with("log-collector", List.of(DETECTION, WAF_LOGS, CONNECTIVITY, PROBE))
                .run(app -> assertThat(app).hasNotFailed());
        with("log-collector", List.of(DETECTION, WAF_LOGS, PROBE))
                .run(app -> assertThat(app)
                        .getFailure()
                        .hasMessage("log-collector needs defenseloop.connectivity.asset-id"));
    }

    /** 목록으로 잘못 적으면 값이 있어 보여도 어댑터는 생기지 않는다. */
    @Test
    void executorDoesNotStartWhenTheAssetIsWrittenAsAList() {
        with("waf-executor", List.of("defenseloop.execution.coraza.asset-id[0]=asset-coraza-crs", WAF_LOGS))
                .run(app -> assertThat(app).getFailure().hasMessageStartingWith("waf-executor needs defenseloop."));
    }

    /** 다른 테스트에서는 Gradle이 환경 변수로 탐지와 수집을 꺼서 프로필 파일의 값이 가려진다. 여기서는 환경 변수를 비우고 파일만 읽는다. */
    @ParameterizedTest
    @ValueSource(
            strings = {
                "control-plane",
                "log-collector",
                "vulnerability-collector",
                "waf-executor",
                "network-policy-executor"
            })
    void profileOfTheRoleNeedsOnlyItsTarget(String role) {
        String[] target = ALLOWED.get(role).stream()
                .filter(List.of(EXECUTION, WAF_LOGS, NETWORK_POLICY, CONNECTIVITY)::contains)
                .map(setting -> "--" + setting)
                .toArray(String[]::new);
        try (var app = new SpringApplicationBuilder(RoleConfiguration.class)
                .web(WebApplicationType.NONE)
                .profiles(role)
                .initializers(it -> it.getEnvironment()
                        .getPropertySources()
                        .replace(
                                StandardEnvironment.SYSTEM_ENVIRONMENT_PROPERTY_SOURCE_NAME,
                                new SystemEnvironmentPropertySource(
                                        StandardEnvironment.SYSTEM_ENVIRONMENT_PROPERTY_SOURCE_NAME, Map.of())))
                .run(target)) {
            assertThat(app.getEnvironment().getProperty("defenseloop.role")).isEqualTo(role);
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"log-collector", "vulnerability-collector", "waf-executor", "network-policy-executor"})
    void doesNotStartWithoutTheSettingsItNeeds(String role) {
        for (String missing : ALLOWED.get(role)) {
            with(
                            role,
                            ALLOWED.get(role).stream()
                                    .filter(it -> !it.equals(missing))
                                    .toList())
                    .run(app -> assertThat(app)
                            .getFailure()
                            .hasMessageStartingWith(role + " needs " + missing.substring(0, missing.indexOf('='))));
        }
    }

    /** 이름이 조금만 달라도 조건에 걸리지 않아 아무 일도 하지 않는 프로세스가 된다. */
    @ParameterizedTest
    @ValueSource(strings = {"", "executor", "WAF_EXECUTOR", "false"})
    void doesNotStartWithAnUnknownRole(String role) {
        with(role, List.of())
                .run(app -> assertThat(app).getFailure().hasMessageStartingWith("defenseloop.role must be one of"));
    }

    @Test
    void oneProcessDoesEverythingWithoutARole() {
        context.withPropertyValues(AGENT, ACCOUNT, DETECTION, EXECUTION, WAF_LOGS)
                .run(app -> assertThat(app).hasNotFailed().doesNotHaveBean(FlywayMigrationStrategy.class));
    }

    @Test
    void needsARoleOnKubernetes() {
        ApplicationContextRunner cluster = context.withPropertyValues("spring.main.cloud-platform=kubernetes");

        cluster.run(app ->
                assertThat(app).getFailure().hasMessage("defenseloop.role is required when running on Kubernetes"));
        cluster.withPropertyValues("defenseloop.role=control-plane")
                .run(app -> assertThat(app).hasNotFailed());
    }

    private ApplicationContextRunner with(String role, List<String> settings) {
        return context.withPropertyValues("defenseloop.role=" + role)
                .withPropertyValues(settings.toArray(String[]::new));
    }
}
