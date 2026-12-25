package io.github.gumwoo.defenseloop.execution;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.Set;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.web.client.HttpClientErrorException;
import org.springframework.web.client.HttpServerErrorException;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

/** 들어오는 규칙만 고치는지, 다루지 않는 모양을 거절하는지 본다. API 서버는 흉내다. */
class NetworkPolicyAdapterTest {

    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final String LEDGER = "ledger-ingress";
    private static final IngressChange ONLY_ORDERS = new IngressChange("ledger", 5432, Set.of("orders"));

    /** 누가 web을 더한 정책. */
    private static final String LOOSENED = """
            [{"from": [{"podSelector": {"matchLabels": {"network-role": "orders"}}},
                       {"podSelector": {"matchLabels": {"network-role": "web"}}}],
              "ports": [{"port": 5432, "protocol": "TCP"}]}]""";

    private static final String RESTORED = """
            [{"from": [{"podSelector": {"matchLabels": {"network-role": "orders"}}}],
              "ports": [{"port": 5432, "protocol": "TCP"}]}]""";

    private final NetworkPolicyApi api = new NetworkPolicyApi();
    private final NetworkPolicyAdapter adapter = new NetworkPolicyAdapter("asset-shop", api.client(), "shop");

    @AfterEach
    void stop() {
        api.close();
    }

    @Test
    void leavesOnlyTheGivenSources() {
        api.changeIngress(LEDGER, LOOSENED);
        PolicySnapshot base = adapter.read(LEDGER);
        assertThat(adapter.sources(base)).containsExactly("orders", "web");

        Preview preview = adapter.preview(base, ONLY_ORDERS);
        assertThat(adapter.tryOut(base, ONLY_ORDERS)).isEmpty();
        assertThat(api.writes()).isZero();
        assertThat(api.ingress(LEDGER)).isEqualTo(JSON.readTree(LOOSENED));

        PolicySnapshot applied = applied(adapter.apply(base, ONLY_ORDERS));

        assertThat(api.ingress(LEDGER)).isEqualTo(JSON.readTree(RESTORED));
        assertThat(preview).isEqualTo(new Preview.Target(applied.sha256()));
        assertThat(adapter.read(LEDGER)).isEqualTo(applied);
        assertThat(adapter.sources(applied)).containsExactly("orders");
    }

    /** 여러 규칙에 나눠 적은 것도 규칙 하나로 모은다. 출발지는 늘 같은 순서로 쓴다. */
    @Test
    void severalRulesBecomeOne() {
        api.changeIngress(LEDGER, """
                [{"from": [{"podSelector": {"matchLabels": {"network-role": "web"}}}],
                  "ports": [{"port": 5432, "protocol": "TCP"}]},
                 {"from": [{"podSelector": {}}], "ports": [{"port": 5432, "protocol": "TCP"}]}]""");

        applied(adapter.apply(adapter.read(LEDGER), new IngressChange("ledger", 5432, Set.of("orders", "audit"))));

        assertThat(api.ingress(LEDGER)).isEqualTo(JSON.readTree("""
                [{"from": [{"podSelector": {"matchLabels": {"network-role": "audit"}}},
                           {"podSelector": {"matchLabels": {"network-role": "orders"}}}],
                  "ports": [{"port": 5432, "protocol": "TCP"}]}]"""));
    }

    /** 승인하는 사람이 보는 값이다. network-role 하나로 고른 것이 아니면 셀렉터를 그대로 알린다. */
    @ParameterizedTest
    @CsvSource(delimiter = '|', textBlock = """
            {} | *
            {"matchLabels": {"network-role": "web"}} | web
            {"matchLabels": {"app": "web"}} | app=web
            {"matchLabels": {"app": "web", "network-role": "web"}} | app=web, network-role=web
            {"matchExpressions": [{"key": "network-role", "operator": "In", "values": ["web", "orders"]}]} | network-role In (web,orders)
            {"matchExpressions": [{"key": "app", "operator": "Exists"}]} | app Exists
            """)
    void describesWhoIsAllowed(String selector, String described) {
        api.changeIngress(LEDGER, """
                [{"from": [{"podSelector": %s}], "ports": [{"port": 5432, "protocol": "TCP"}]}]""".formatted(selector));

        PolicySnapshot base = adapter.read(LEDGER);

        assertThat(adapter.sources(base)).containsExactly(described);
        assertThat(adapter.preview(base, ONLY_ORDERS)).isInstanceOf(Preview.Target.class);
    }

    /** from이나 ports가 없으면 모두 연다는 뜻이다. 여기서 고치면 사람이 일부러 연 것까지 지울 수 있다. */
    @ParameterizedTest
    @ValueSource(
            strings = {
                "[]",
                "[{}]",
                "[{\"ports\": [{\"port\": 5432, \"protocol\": \"TCP\"}]}]",
                "[{\"from\": [], \"ports\": [{\"port\": 5432, \"protocol\": \"TCP\"}]}]",
                "[{\"from\": [{\"podSelector\": {}}]}]",
                "[{\"from\": [{\"podSelector\": {}}], \"ports\": []}]",
                "[{\"from\": [{\"podSelector\": {}}], \"ports\": [{\"port\": 9090, \"protocol\": \"TCP\"}]}]",
                "[{\"from\": [{\"podSelector\": {}}], \"ports\": [{\"port\": 5432, \"protocol\": \"UDP\"}]}]",
                "[{\"from\": [{\"podSelector\": {}}], \"ports\": [{\"port\": \"pg\", \"protocol\": \"TCP\"}]}]",
                "[{\"from\": [{\"podSelector\": {}}], \"ports\": [{\"port\": 5432, \"endPort\": 5433, \"protocol\": \"TCP\"}]}]",
                "[{\"from\": [{\"podSelector\": {}}], \"ports\": [{\"port\": 5432, \"protocol\": \"TCP\"}, {\"port\": 22, \"protocol\": \"TCP\"}]}]",
                "[{\"from\": [{\"ipBlock\": {\"cidr\": \"0.0.0.0/0\"}}], \"ports\": [{\"port\": 5432, \"protocol\": \"TCP\"}]}]",
                "[{\"from\": [{\"namespaceSelector\": {}}], \"ports\": [{\"port\": 5432, \"protocol\": \"TCP\"}]}]",
                "[{\"from\": [{\"podSelector\": {}, \"namespaceSelector\": {}}], \"ports\": [{\"port\": 5432, \"protocol\": \"TCP\"}]}]",
                "[{\"from\": [{\"podSelector\": {}}], \"ports\": [{\"port\": 5432, \"protocol\": \"TCP\"}]}, {}]",
            })
    void leavesAnyOtherShapeToAPerson(String ingress) {
        api.changeIngress(LEDGER, ingress);

        assertNotApplicable("정책이 다루는 모양이 아님");
    }

    /** 이 정책이 다른 서비스도 지키면, 고칠 때 그 서비스의 통신까지 바뀐다. */
    @ParameterizedTest
    @CsvSource(delimiter = '|', textBlock = """
            podSelector | {}
            podSelector | {"matchLabels": {"app": "orders"}}
            podSelector | {"matchLabels": {"app": "ledger", "tier": "db"}}
            policyTypes | ["Ingress", "Egress"]
            policyTypes | ["Egress"]
            """)
    void leavesAPolicyOfOtherPodsToAPerson(String field, String value) {
        api.changeIngress(LEDGER, LOOSENED);
        api.changeOutside(LEDGER, it -> ((ObjectNode) it.path("spec")).set(field, JSON.readTree(value)));

        assertNotApplicable("정책이 다루는 모양이 아님");
    }

    /** 정책이 이미 맞는데 통신이 열려 있으면 다른 정책이 연 것이다. */
    @Test
    void hasNothingToChangeWhenThePolicyAlreadyAllowsOnlyThose() {
        assertNotApplicable("정책은 이미 허용한 출발지만 열고 있음. 다른 정책이 연 것인지 확인 필요");
    }

    @Test
    void doesNotOverwriteAChangeMadeAfterReading() {
        api.changeIngress(LEDGER, LOOSENED);
        PolicySnapshot base = adapter.read(LEDGER);
        api.changeOutside(LEDGER, it -> {});

        assertThat(adapter.tryOut(base, ONLY_ORDERS)).contains("정하는 사이 다른 쪽이 정책을 바꿈");
        assertThat(adapter.apply(base, ONLY_ORDERS)).isEqualTo(new ChangeResult.Conflict());
        assertThat(api.writes()).isZero();
    }

    /** 권한이나 승인 정책이 막은 것이다. 답에 든 정책의 값은 사유에 옮기지 않는다. */
    @ParameterizedTest
    @ValueSource(ints = {400, 403, 404, 422})
    void refusalOfTheApiServerIsNotRetried(int status) {
        api.changeIngress(LEDGER, LOOSENED);
        PolicySnapshot base = adapter.read(LEDGER);
        api.failPatchWith(status);

        String reason = "API 서버가 요청을 거절함(HTTP " + status + ")";
        assertThat(adapter.tryOut(base, ONLY_ORDERS)).contains(reason);
        assertThat(adapter.apply(base, ONLY_ORDERS)).isEqualTo(new ChangeResult.NotApplicable(reason));
    }

    /** API 서버가 바쁘거나 토큰이 바뀌는 사이일 수 있다. */
    @ParameterizedTest
    @ValueSource(ints = {401, 429})
    void refusalThatMayPassIsLeftToTheNextAttempt(int status) {
        PolicySnapshot before = adapter.read(LEDGER);
        api.changeIngress(LEDGER, LOOSENED);
        PolicySnapshot applied = adapter.read(LEDGER);
        api.failPatchWith(status);

        assertThatThrownBy(() -> adapter.apply(applied, ONLY_ORDERS)).isInstanceOf(HttpClientErrorException.class);
        assertThatThrownBy(() -> adapter.rollback(applied, before)).isInstanceOf(HttpClientErrorException.class);
    }

    /** 반영됐는지 모른다. 부르는 쪽이 다시 읽어 가린다. */
    @Test
    void serverErrorMeansTheResultIsUnknown() {
        api.changeIngress(LEDGER, LOOSENED);
        PolicySnapshot base = adapter.read(LEDGER);
        api.loseNextAnswer();

        assertThatThrownBy(() -> adapter.apply(base, ONLY_ORDERS)).isInstanceOf(HttpServerErrorException.class);

        assertThat(adapter.preview(base, ONLY_ORDERS))
                .isEqualTo(new Preview.Target(adapter.read(LEDGER).sha256()));
    }

    /** 저장될 정책이 승인받은 것과 다르면 승인 단계로 보내지 않는다. */
    @Test
    void tryOutNoticesAPolicyThatWouldBeStoredDifferently() {
        api.changeIngress(LEDGER, LOOSENED);
        api.mutateOnWrite(
                it -> ((ObjectNode) it.path("metadata")).putObject("labels").put("team", "platform"));

        assertThat(adapter.tryOut(adapter.read(LEDGER), ONLY_ORDERS)).contains("API 서버가 저장할 정책이 정한 것과 다름");
    }

    @Test
    void rollbackPutsBackTheRulesFromBefore() {
        api.changeIngress(LEDGER, LOOSENED);
        PolicySnapshot before = adapter.read(LEDGER);
        PolicySnapshot applied = applied(adapter.apply(before, ONLY_ORDERS));

        PolicySnapshot restored = applied(adapter.rollback(applied, before));

        assertThat(api.ingress(LEDGER)).isEqualTo(JSON.readTree(LOOSENED));
        assertThat(restored.sha256()).isEqualTo(before.sha256());
        assertThat(applied(adapter.rollback(applied, before))).isEqualTo(restored);
        assertThat(api.writes()).isEqualTo(2);
    }

    @Test
    void rollbackLeavesAPolicyThatSomeoneElseChanged() {
        api.changeIngress(LEDGER, LOOSENED);
        PolicySnapshot before = adapter.read(LEDGER);
        PolicySnapshot applied = applied(adapter.apply(before, ONLY_ORDERS));
        api.changeOutside(
                LEDGER,
                it -> ((ObjectNode) it.path("metadata")).putObject("labels").put("team", "platform"));

        assertThat(adapter.rollback(applied, before)).isEqualTo(new ChangeResult.Conflict());
        assertThat(api.ingress(LEDGER)).isEqualTo(JSON.readTree(RESTORED));
    }

    /** 클러스터를 다시 만들면 내용이 같아도 uid가 다르다. 옛 기록으로 새 클러스터의 정책을 고치지 않는다. */
    @Test
    void samePolicyInARebuiltClusterIsAnotherPolicy() {
        PolicySnapshot old = adapter.read(LEDGER);

        api.changeOutside(LEDGER, it -> {});
        assertThat(adapter.read(LEDGER).sha256()).isEqualTo(old.sha256());

        api.reset();
        assertThat(adapter.read(LEDGER).sha256()).isNotEqualTo(old.sha256());
    }

    @Test
    void aChangeThatLeavesNobodyCannotBeMade() {
        assertThatThrownBy(() -> new IngressChange("ledger", 5432, Set.of()))
                .isInstanceOf(IllegalArgumentException.class);
    }

    private void assertNotApplicable(String reason) {
        PolicySnapshot base = adapter.read(LEDGER);
        assertThat(adapter.preview(base, ONLY_ORDERS)).isEqualTo(new Preview.NotApplicable(reason));
        assertThat(adapter.apply(base, ONLY_ORDERS)).isEqualTo(new ChangeResult.NotApplicable(reason));
        assertThat(api.writes()).isZero();
    }

    private static PolicySnapshot applied(ChangeResult result) {
        assertThat(result).isInstanceOf(ChangeResult.Applied.class);
        return ((ChangeResult.Applied) result).current();
    }
}
