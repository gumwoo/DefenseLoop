package io.github.gumwoo.defenseloop.execution;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.sun.net.httpserver.HttpServer;
import io.github.gumwoo.defenseloop.aws.AwsApiException;
import io.github.gumwoo.defenseloop.execution.RuleActionChange.Action;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.Set;
import java.util.function.Consumer;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Named;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

/** Web ACL을 읽고 쓰는 규칙(docs/design/waf-adapter.md). 실제 AWS WAF에서 확인한 것도 그 문서에 있다. */
class AwsWafAdapterTest {

    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final RuleActionChange BLOCK_SQLI = new RuleActionChange(Action.BLOCK, Set.of("SQLi_BODY"));

    private final WebAclApi api = new WebAclApi();
    private Node first;
    private Node second;
    private AwsWafAdapter adapter;

    /** 같은 포트를 쓰는 ALB 노드 둘. 이름 하나가 두 주소를 가리킨다. */
    @BeforeEach
    void start() throws Exception {
        first = new Node("127.0.0.1", 0);
        second = new Node("127.0.0.2", first.server.getAddress().getPort());
        adapter = new AwsWafAdapter(
                "asset-aws",
                api.client(),
                "lab-acl",
                "a1b2c3d4-5678-90ab-cdef-EXAMPLE11111",
                URI.create("http://alb.test:" + first.server.getAddress().getPort()),
                List.of(),
                host -> new InetAddress[] {first.address(), second.address()});
    }

    @AfterEach
    void stop() {
        api.close();
        first.server.stop(0);
        second.server.stop(0);
    }

    @Test
    void changesOnlyTheRuleAndTheMarker() {
        ObjectNode before = api.webAcl();

        PolicySnapshot applied = applied(adapter.apply(adapter.read(), BLOCK_SQLI));

        ObjectNode expected = before.deepCopy();
        override(expected, 1, 1).set("ActionToUse", JSON.readTree("{\"Block\":{}}"));
        ObjectNode actual = api.webAcl();
        String marker = marker(actual);
        probe(expected).put("SearchString", encoded(marker));
        assertThat(actual).isEqualTo(expected);
        assertThat(marker).matches("[0-9a-f]{64}");
        assertThat(applied).isEqualTo(adapter.read());
    }

    @Test
    void appliesOnTopOfCurrentPolicy() {
        PolicySnapshot one = applied(adapter.apply(adapter.read(), BLOCK_SQLI));
        PolicySnapshot two = applied(adapter.apply(one, new RuleActionChange(Action.BLOCK, Set.of("GenericLFI_BODY"))));
        assertThat(adapter.blockedRules(two))
                .contains(Set.of("CrossSiteScripting_BODY", "SQLi_BODY", "GenericLFI_BODY"));

        PolicySnapshot back =
                applied(adapter.apply(two, new RuleActionChange(Action.COUNT, Set.of("GenericLFI_BODY"))));

        assertThat(adapter.blockedRules(back)).isEqualTo(adapter.blockedRules(one));
    }

    /** 표지까지 같아야 한다. 표지는 바꾸기 전 정책에서 정해지므로 같은 정책 위에 쓰면 늘 같다. */
    @Test
    void previewTellsTheHashOfThePolicyThatIsWritten() {
        PolicySnapshot base = adapter.read();
        Preview preview = adapter.preview(base, BLOCK_SQLI);
        assertThat(api.updates()).isZero();

        applied(adapter.apply(base, BLOCK_SQLI));

        assertThat(preview).isEqualTo(new Preview.Target(adapter.read().sha256()));
        assertThat(adapter.preview(base, new RuleActionChange(Action.BLOCK, Set.of("SQLi_BODi"))))
                .isEqualTo(new Preview.NotApplicable("동작을 바꿀 수 없는 규칙 이름이 있음"));
    }

    @Test
    void onlyRulesListedInThePolicyCanChange() {
        PolicySnapshot policy = adapter.read();

        assertThat(adapter.blockedRules(policy)).contains(Set.of("CrossSiteScripting_BODY"));
        assertThat(adapter.canChange(policy, "SQLi_BODY")).isTrue();
        for (String rule : new String[] {"sqli_body", "Log4JRCE_BODY", "rate-limit-by-hand", "Default_Action"}) {
            assertThat(adapter.canChange(policy, rule)).as(rule).isFalse();
        }
        // AWS는 없는 규칙 이름을 오류 없이 무시한다. 보내면 바뀐 것이 없는데 적용됐다고 기록된다.
        assertThat(adapter.apply(policy, new RuleActionChange(Action.BLOCK, Set.of("SQLi_BODY", "SQLi_BODi"))))
                .isInstanceOf(ChangeResult.NotApplicable.class);
        assertThat(api.updates()).isZero();
    }

    static Stream<Named<Consumer<ObjectNode>>> policiesWhoseRulesCannotBeTold() {
        return Stream.of(
                Named.of("표지 규칙 없음", acl -> ((ArrayNode) acl.get("Rules")).remove(0)),
                Named.of("표지 규칙보다 먼저 보는 규칙", acl -> rule(acl, 0).put("Priority", 15)),
                Named.of("표지 규칙이 다른 코드로 답함", acl -> rule(acl, 0).set("Action", JSON.readTree("{\"Block\":{}}"))),
                Named.of("표지 규칙이 부분만 맞춰 봄", acl -> probe(acl).put("PositionalConstraint", "CONTAINS")),
                Named.of(
                        "표지 규칙이 다른 헤더를 봄",
                        acl -> probe(acl)
                                .set("FieldToMatch", JSON.readTree("{\"SingleHeader\":{\"Name\":\"user-agent\"}}"))),
                Named.of("그룹 전체를 관측으로 덮어씀", acl -> rule(acl, 1).set("OverrideAction", JSON.readTree("{\"Count\":{}}"))),
                Named.of("그룹 버전을 고정하지 않음", acl -> group(acl, 1).remove("Version")),
                Named.of("그룹 버전이 LATEST", acl -> group(acl, 1).put("Version", "LATEST")),
                Named.of(
                        "관측도 차단도 아닌 동작",
                        acl -> override(acl, 1, 0).set("ActionToUse", JSON.readTree("{\"Captcha\":{}}"))),
                Named.of("두 그룹에 같은 규칙 이름", acl -> override(acl, 1, 0).put("Name", "GenericLFI_BODY")));
    }

    @ParameterizedTest
    @MethodSource("policiesWhoseRulesCannotBeTold")
    void doesNotGuess(Consumer<ObjectNode> byHand) {
        api.changeOutside(byHand);
        PolicySnapshot policy = adapter.read();

        assertThat(adapter.blockedRules(policy)).isEmpty();
        assertThat(adapter.canChange(policy, "SQLi_BODY")).isFalse();
        assertThat(adapter.apply(policy, BLOCK_SQLI)).isInstanceOf(ChangeResult.NotApplicable.class);
        assertThat(api.updates()).isZero();
    }

    @Test
    void doesNotApplyOverSomeoneElsesChange() {
        PolicySnapshot base = adapter.read();
        api.changeOutside(acl -> rule(acl, 3).put("Priority", 31));
        ObjectNode others = api.webAcl();

        assertThat(adapter.apply(base, BLOCK_SQLI)).isInstanceOf(ChangeResult.Conflict.class);
        assertThat(api.webAcl()).isEqualTo(others);
    }

    /** 거절은 바뀌지 않은 것이 확실하다. 그 밖의 실패는 결과를 모르므로 예외로 둔다. */
    @Test
    void refusalIsNotAnUnknownResult() {
        PolicySnapshot base = adapter.read();

        api.failUpdatesWith(400, "WAFExpiredManagedRuleGroupVersionException");
        assertThat(adapter.apply(base, BLOCK_SQLI))
                .isEqualTo(new ChangeResult.NotApplicable("AWS가 요청을 거절함(WAFExpiredManagedRuleGroupVersionException)"));

        api.failUpdatesWith(500, "WAFInternalErrorException");
        assertThatThrownBy(() -> adapter.apply(base, BLOCK_SQLI)).isInstanceOf(AwsApiException.class);
    }

    @Test
    void rollsBackToExactlyWhatWasThere() {
        ObjectNode initial = api.webAcl();
        PolicySnapshot before = adapter.read();
        PolicySnapshot applied = applied(adapter.apply(before, BLOCK_SQLI));

        PolicySnapshot restored = applied(adapter.rollback(applied, before));

        assertThat(api.webAcl()).isEqualTo(initial);
        assertThat(restored.sha256()).isEqualTo(before.sha256());
        // 되돌린 뒤 응답을 받지 못해 다시 부른 경우
        assertThat(applied(adapter.rollback(applied, before))).isEqualTo(restored);
        assertThat(api.updates()).isEqualTo(2);
    }

    @Test
    void doesNotRollBackSomeoneElsesChange() {
        PolicySnapshot before = adapter.read();
        PolicySnapshot applied = applied(adapter.apply(before, BLOCK_SQLI));
        api.changeOutside(acl -> acl.set("SettingAwsAddedLater", JSON.readTree("{\"Enabled\":false}")));

        assertThat(adapter.rollback(applied, before)).isInstanceOf(ChangeResult.Conflict.class);
        assertThat(adapter.verify(applied)).isEqualTo(Propagation.CHANGED);
        assertThat(api.updates()).isEqualTo(1);
    }

    @Test
    void policyIsActiveOnlyWhenEveryNodeHasIt() {
        PolicySnapshot before = adapter.read();
        assertThat(adapter.verify(before)).isEqualTo(Propagation.PENDING);
        first.load();
        second.load();
        assertThat(adapter.verify(before)).isEqualTo(Propagation.ACTIVE);

        PolicySnapshot applied = applied(adapter.apply(before, BLOCK_SQLI));
        assertThat(adapter.verify(applied)).isEqualTo(Propagation.PENDING);
        first.load();
        assertThat(adapter.verify(applied)).isEqualTo(Propagation.PENDING);
        second.load();
        assertThat(adapter.verify(applied)).isEqualTo(Propagation.ACTIVE);

        // 실행기가 쓴 정책끼리도 표지가 달라야 한다. 같으면 앞 정책이 켜져 있는 것을 새 정책으로 본다.
        PolicySnapshot next =
                applied(adapter.apply(applied, new RuleActionChange(Action.BLOCK, Set.of("GenericLFI_BODY"))));
        assertThat(adapter.verify(next)).isEqualTo(Propagation.PENDING);

        PolicySnapshot restored = applied(adapter.rollback(next, applied));
        assertThat(adapter.verify(restored)).isEqualTo(Propagation.ACTIVE);
    }

    /** 포트 포워딩으로 붙으면 이름 하나로 모든 노드를 찾을 수 없다. 적어 준 주소에 모두 묻고, 이름은 찾지 않는다. */
    @Test
    void asksEveryProbeUrlInsteadOfTheName() {
        AwsWafAdapter forwarded = new AwsWafAdapter(
                "asset-aws",
                api.client(),
                "lab-acl",
                "a1b2c3d4-5678-90ab-cdef-EXAMPLE11111",
                first.url(),
                List.of(first.url(), second.url()),
                host -> {
                    throw new UnknownHostException(host);
                });
        PolicySnapshot policy = forwarded.read();

        first.load();
        assertThat(forwarded.verify(policy)).isEqualTo(Propagation.PENDING);
        second.load();
        assertThat(forwarded.verify(policy)).isEqualTo(Propagation.ACTIVE);
    }

    /** 사람이 콘솔에서 규칙만 풀면 표지는 남는다. 같은 규칙을 다시 올릴 때 표지가 그대로면, 규칙이 풀린 정책을 새 정책으로 본다. */
    @Test
    void markerIsNewEvenIfTheChangeWasUndoneByHand() {
        applied(adapter.apply(adapter.read(), BLOCK_SQLI));
        api.changeOutside(acl -> override(acl, 1, 1).set("ActionToUse", JSON.readTree("{\"Count\":{}}")));
        first.load();
        second.load();

        PolicySnapshot again = applied(adapter.apply(adapter.read(), BLOCK_SQLI));

        assertThat(adapter.verify(again)).isEqualTo(Propagation.PENDING);
    }

    /** 되돌리지 못했으면 나쁜 정책이 켜져 있다. 자격 증명 만료 같은 이유를 사람이 바로 볼 수 있어야 한다. */
    @Test
    void refusedReadDuringRollbackSaysWhy() {
        PolicySnapshot before = adapter.read();
        PolicySnapshot applied = applied(adapter.apply(before, BLOCK_SQLI));
        api.refuseReadsWith("ExpiredTokenException");

        assertThat(adapter.rollback(applied, before))
                .isEqualTo(new ChangeResult.NotApplicable("AWS가 요청을 거절함(ExpiredTokenException)"));
        assertThat(api.updates()).isEqualTo(1);
    }

    /** 잠금 토큰은 내용이 같아도 바뀔 수 있다. 되돌릴 때는 방금 읽은 토큰을 쓴다. */
    @Test
    void rollsBackEvenIfOnlyTheTokenChanged() {
        PolicySnapshot before = adapter.read();
        PolicySnapshot applied = applied(adapter.apply(before, BLOCK_SQLI));
        api.changeOutside(acl -> {});

        assertThat(applied(adapter.rollback(applied, before)).sha256()).isEqualTo(before.sha256());
    }

    @Test
    void missingWebAclIsAnError() {
        AwsWafAdapter other =
                new AwsWafAdapter("asset-aws", api.client(), "other-acl", "a1b2c3d4", first.url(), List.of());

        assertThatThrownBy(other::read).isInstanceOf(AwsApiException.class);
    }

    private static PolicySnapshot applied(ChangeResult result) {
        assertThat(result).isInstanceOf(ChangeResult.Applied.class);
        return ((ChangeResult.Applied) result).current();
    }

    private static ObjectNode rule(ObjectNode acl, int index) {
        return acl.get("Rules").get(index).asObject();
    }

    private static ObjectNode probe(ObjectNode acl) {
        return rule(acl, 0).get("Statement").get("ByteMatchStatement").asObject();
    }

    private static ObjectNode group(ObjectNode acl, int index) {
        return rule(acl, index)
                .get("Statement")
                .get("ManagedRuleGroupStatement")
                .asObject();
    }

    private static ObjectNode override(ObjectNode acl, int rule, int index) {
        return group(acl, rule).get("RuleActionOverrides").get(index).asObject();
    }

    private static String marker(JsonNode acl) {
        return new String(
                Base64.getDecoder()
                        .decode(probe(acl.asObject()).get("SearchString").asString()),
                StandardCharsets.UTF_8);
    }

    private static String encoded(String value) {
        return Base64.getEncoder().encodeToString(value.getBytes(StandardCharsets.UTF_8));
    }

    /** ALB 노드 하나. load를 부를 때까지 앞서 읽은 정책으로 답한다. */
    private final class Node {

        private final HttpServer server;
        private volatile String marker = "not loaded";

        Node(String host, int port) throws Exception {
            server = HttpServer.create(new InetSocketAddress(host, port), 0);
            server.createContext("/", exchange -> {
                boolean matched = marker.equals(exchange.getRequestHeaders().getFirst("x-defenseloop-policy-sha256"));
                exchange.sendResponseHeaders(matched ? 418 : 200, -1);
                exchange.close();
            });
            server.start();
        }

        InetAddress address() {
            return server.getAddress().getAddress();
        }

        URI url() {
            return URI.create("http://" + address().getHostAddress() + ":"
                    + server.getAddress().getPort());
        }

        void load() {
            marker = marker(api.webAcl());
        }
    }
}
