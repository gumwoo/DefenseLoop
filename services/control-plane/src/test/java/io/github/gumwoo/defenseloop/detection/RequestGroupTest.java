package io.github.gumwoo.defenseloop.detection;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.gumwoo.defenseloop.waflog.IncidentRequests.Ungrouped;
import io.github.gumwoo.defenseloop.waflog.RequestRules.Request;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import org.junit.jupiter.api.Test;

/** 어떤 요청을 같은 사건으로 보는지(docs/design/waf-incident.md). */
class RequestGroupTest {

    @Test
    void numbersInThePathAreNotCompared() {
        assertThat(passed("GET", "/rest/products/16/reviews", "942100"))
                .isEqualTo(passed("GET", "/rest/products/7/reviews", "942100"))
                .hasValue(new RequestGroup("GET", "/rest/products/{n}/reviews", false, List.of("942100")));
        assertThat(patternOf("/16/7/")).isEqualTo("/{n}/{n}/");
        assertThat(patternOf("/api/v2/a1/12b/3.js")).isEqualTo("/api/v2/a1/12b/3.js");
        assertThat(patternOf(null)).isEmpty();
    }

    @Test
    void methodPathResultAndRulesAllMatter() {
        assertThat(Set.of(
                        passed("GET", "/a", "942100"),
                        passed("POST", "/a", "942100"),
                        passed("GET", "/b", "942100"),
                        passed("GET", "/a", "942100", "942190"),
                        blocked("BLOCK", "942100")))
                .hasSize(5);
    }

    /** 막은 규칙과 막지 않고 걸린 규칙을 가리지 않는다. 막은 규칙은 순서에 따라 달라진다. */
    @Test
    void blockingRuleIsOneOfTheRules() {
        assertThat(blocked("BLOCK", "942190", "942100"))
                .isEqualTo(blocked("BLOCK", "942100", "942190"))
                .hasValue(new RequestGroup("GET", "/a", true, List.of("942100", "942190")));
        assertThat(blocked("CAPTCHA", "942100")).isEqualTo(blocked("BLOCK", "942100"));
    }

    @Test
    void rulesThatDetectNothingAreIgnored() {
        assertThat(passed("GET", "/a", "942100", "949110", "959100", "980170"))
                .isEqualTo(passed("GET", "/a", "942100"));
        assertThat(passed("GET", "/a")).isEmpty();
        assertThat(blocked("BLOCK", "200002")).as("깨진 JSON 본문").isEmpty();
        assertThat(blocked("BLOCK", "200007", "942100")).isEqualTo(blocked("BLOCK", "942100"));
        assertThat(blocked("BLOCK", "10000")).as("Coraza의 표지 요청").isEmpty();
        assertThat(blocked("BLOCK", "defenseloop-policy-probe"))
                .as("AWS WAF의 표지 요청")
                .isEmpty();
        assertThat(RequestGroup.of(request("GET", "/a", "ALLOW", "Default_Action")))
                .isEmpty();
        assertThat(RequestGroup.of(request("GET", "/a", "ALLOW", "Default_Action", "SQLi_BODY")))
                .hasValue(new RequestGroup("GET", "/a", false, List.of("SQLi_BODY")));
    }

    /** 정책이 켜지기 전의 표지 요청은 표지 규칙에 걸리지 않는다. 그것과 다른 데가 있으면 사건이다. */
    @Test
    void probeSentBeforeThePolicyIsActiveIsIgnored() {
        assertThat(passed("GET", "/", "920350")).isEmpty();
        assertThat(RequestGroup.of(request("GET", "/", "BLOCK", "920350"))).isEmpty();
        assertThat(passed("GET", "/", "920350", "942100")).isPresent();
        assertThat(passed("GET", "/", "942100")).isPresent();
        assertThat(passed("POST", "/", "920350")).isPresent();
        assertThat(passed("GET", "/login", "920350")).isPresent();
        Ungrouped withQuery = new Ungrouped(
                1,
                Instant.EPOCH,
                null,
                false,
                "GET",
                "/",
                "q=1",
                null,
                null,
                null,
                new Request("ALLOW", null, Set.of("920350")));
        assertThat(RequestGroup.of(withQuery)).isPresent();
    }

    @Test
    void titleSaysWhatHappenedWhereAndByWhichRules() {
        assertThat(passed("GET", "/rest/products/1/reviews", "942360", "942100", "942270", "942190")
                        .orElseThrow()
                        .title())
                .isEqualTo("WAF를 통과한 요청: GET /rest/products/{n}/reviews 규칙 942100, 942190, 942270 외 1개");
        RequestGroup blocked = blocked("BLOCK", "942100").orElseThrow();
        assertThat(blocked.title()).isEqualTo("WAF가 막은 요청: GET /a 규칙 942100");
        assertThat(blocked.ofManyPaths().title()).isEqualTo("WAF가 막은 요청: 여러 경로 규칙 942100");
    }

    /** 메서드와 경로는 공격자가 쓴다. U+202E는 뒤에 오는 글자를 거꾸로 보이게 한다. */
    @Test
    void titleIsSafeToShow() {
        String title = passed("G\u0007T" + "X".repeat(100), "/\u202Egpj.exe\n승인됨" + "a".repeat(500), "942100")
                .orElseThrow()
                .title();
        assertThat(title)
                .startsWith("WAF를 통과한 요청: G?T")
                .contains("… /?gpj.exe????aaa")
                .endsWith("… 규칙 942100")
                .hasSizeLessThan(200);
    }

    private static String patternOf(String path) {
        return passed("GET", path, "942100").orElseThrow().pathPattern();
    }

    private static Optional<RequestGroup> passed(String method, String path, String... rules) {
        return RequestGroup.of(request(method, path, "ALLOW", null, rules));
    }

    private static Optional<RequestGroup> blocked(String action, String blockedBy, String... rules) {
        return RequestGroup.of(request("GET", "/a", action, blockedBy, rules));
    }

    private static Ungrouped request(String method, String path, String action, String endedBy, String... rules) {
        return new Ungrouped(
                1,
                Instant.EPOCH,
                null,
                false,
                method,
                path,
                null,
                null,
                null,
                null,
                new Request(action, endedBy, Set.of(rules)));
    }
}
