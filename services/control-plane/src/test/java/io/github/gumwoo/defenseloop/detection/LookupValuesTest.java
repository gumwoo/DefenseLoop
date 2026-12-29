package io.github.gumwoo.defenseloop.detection;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.gumwoo.defenseloop.detection.LookupProperties.Endpoint;
import io.github.gumwoo.defenseloop.waflog.IncidentRequests.Ungrouped;
import io.github.gumwoo.defenseloop.waflog.LookupRequests.Lookup;
import io.github.gumwoo.defenseloop.waflog.RequestRules.Request;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

/** 요청에서 조회 값을 뽑는 규칙. docs/design/lookup-incident.md. */
class LookupValuesTest {

    private static final String PATH = "/rest/user/security-question";
    private static final String IP = "192.0.2.1";

    private final LookupValues values =
            new LookupValues(List.of(new Endpoint("security-question", "GET", PATH, "email", false, List.of())));

    private static final String HMAC = "ab".repeat(32);

    private final LookupValues accounts =
            new LookupValues(List.of(new Endpoint("address-list", "GET", "/api/Addresss", null, true, List.of())));

    /**
     * 로컬의 Juice Shop에 보내 같은 답을 받았거나 Coraza를 거쳐 앱에 같은 요청으로 간 것이다. 역슬래시가 들고 {@code /}로 시작하는 둘은 주소 끝에 {@code #}이 있을
     * 때만 답했다. {@code %2D}는 500으로 답했지만 시도한 조회라 센다.
     */
    @ParameterizedTest
    @CsvSource({
        "GET, /rest/user/security-question, email=a@b.c",
        "HEAD, /rest/user/security-question, email=a@b.c",
        "GET, /REST/User/Security-Question, email=a@b.c",
        "GET, //rest//user/security-question/, email=a@b.c",
        "GET, http://shop.example:8080/rest/user/security-question, email=a@b.c",
        "GET, http://rest/user/security-question, email=a@b.c",
        "GET, /rest/user/security%2Dquestion, email=a@b.c",
        "GET, /rest/user/security-question, email=a%40b.c",
        "GET, /rest/user/security-question, %65mail=a@b.c",
        "GET, /rest/user/security-question, email[]=a@b.c",
        "GET, /rest/user/security-question, email%5B0%5D=a@b.c",
        "GET, /rest/user/security-question, email[]x=a@b.c",
        "GET, /rest/user/security-question, [email]=a@b.c",
        "GET, /rest/user/security-question, %5Bemail%5D=a@b.c",
        "GET, /rest/user/security-question, [email][0]=a@b.c",
        "GET, /rest/user/security-question, [email]x=a@b.c",
        "GET, /rest/user/security-question, %5Bemail%5D%ff=a@b.c",
        "GET, /rest/user/security-question, email%5b%5d%zz=a@b.c",
        "GET, /rest/user/security-question, %65mail[]%EF%BF%BD=a@b.c",
        "GET, /rest/user/security-question, [%65mail]%EF%BF%BD=a@b.c",
        "GET, /rest\\user\\security-question, email=a@b.c",
        "GET, http:///\\x/rest/user/security-question, email=a@b.c",
        "GET, x:///\\u@h/rest/user/security-question/, email=a@b.c",
        "GET, /\\u@h/rest/user/security-question, email=a@b.c",
        "GET, /rest/user/security-question, x=1&&email=a@b.c&y",
    })
    void sameLookupWrittenDifferently(String method, String path, String query) {
        Lookup plain = lookup("GET", PATH, "email=a@b.c", IP).orElseThrow();
        assertThat(plain.api()).isEqualTo("security-question");
        assertThat(plain.client()).isEqualTo(IP);
        assertThat(lookup(method, path, query, IP)).contains(plain);
    }

    /** 무작위로 다르게 쓴 요청 가운데 실제 Juice Shop이 알아듣고 답한 것(experiments/probe-lookup-spellings). 하나라도 놓치면 그 모양으로 세기를 피할 수 있다. */
    @Test
    void everythingTheShopUnderstoodIsCounted() throws IOException {
        List<String> answered = probed("answered.txt");
        assertThat(answered).hasSizeGreaterThan(900);
        assertThat(answered)
                .allSatisfy(request -> assertThat(lookup(request)).as(request).isPresent());
    }

    /** 이메일 셋을 늘 같은 순서로 쓰고 이름만 바꿔 보낸 것이다. 줄 앞의 번호는 앱이 답한 질문이고 사람마다 다르다. 다른 사람을 조회했는데 같은 값이면 그만큼 덜 센다. */
    @Test
    void requestsAnsweredForDifferentPeopleAreDifferentValues() throws IOException {
        List<String> answered = probed("several.txt");
        assertThat(answered).hasSizeGreaterThan(900);
        Map<String, Set<String>> peopleByValue = answered.stream()
                .map(line -> line.split(" ", 2))
                .collect(Collectors.groupingBy(
                        line -> lookup(line[1]).orElseThrow().valueSha256(),
                        Collectors.mapping(line -> line[0], Collectors.toSet())));
        assertThat(peopleByValue.values())
                .allSatisfy(people -> assertThat(people).hasSize(1));
    }

    @ParameterizedTest
    @CsvSource({
        "POST, /rest/user/security-question, email=a",
        "GET, /rest/user/security-question/x, email=a",
        "GET, /rest/user, email=a",
        "GET, /rest/user/security-question, mail=a",
        "GET, /rest/user/security-question, x=email",
        "GET, /rest/user/security-question, []email=a",
        "GET, /rest/user/security-question, email%ff=a",
        "GET, /rest/user/security-question, [[email]]=a",
        "GET, /rest/user/security-question, email[=a",
        "GET, /rest/user/security-question, [email=a",
        "GET, /rest/user/security-question,",
        "GET, , email=a",
        ", /rest/user/security-question, email=a",
    })
    void otherRequestsAreNotLookups(String method, String path, String query) {
        assertThat(lookup(method, path, query, IP)).isEmpty();
    }

    /** 앱에 닿지 않은 요청은 조회가 아니다. 규칙에 걸렸어도 통과했으면 조회다. */
    @Test
    void onlyRequestsThatReachedTheApp() {
        for (String stopped : List.of("BLOCK", "CAPTCHA", "CHALLENGE")) {
            assertThat(values.of(request("GET", PATH, "email=a", IP, new Request(stopped, "942100", Set.of()))))
                    .isEmpty();
        }
        assertThat(values.of(request("GET", PATH, "email=a", IP, new Request("ALLOW", null, Set.of("942100")))))
                .isPresent();
        assertThat(lookup("GET", PATH, "email=a", null)).isEmpty();
    }

    /** 예외가 나면 묶기가 매번 같은 요청에서 멈춘다. */
    @ParameterizedTest
    @ValueSource(strings = {"%zz", "%", "a%", "%ff", "%f", "+", "\u0000", "\uD800", "", "=", "%00"})
    void whateverIsSentIsAValue(String value) {
        assertThat(lookup("GET", PATH, "email=" + value, IP)).isPresent();
        assertThat(lookup("GET", "/" + value, "email=a", IP)).isEmpty();
        assertThat(lookup("GET", PATH, value, IP)).isEmpty();
    }

    @Test
    void differentValuesStayDifferent() {
        assertThat(List.of("%ff", "%fe", "%zz", "%", "", "a", "A", "a+b", "a%2Bb").stream()
                        .map(value -> lookup("GET", PATH, "email=" + value, IP)
                                .orElseThrow()
                                .valueSha256()))
                .doesNotHaveDuplicates();
    }

    /** 요청 하나로 기준을 넘길 수 없다. */
    @Test
    void repeatedNamesAreOneValue() {
        Lookup both = lookup("GET", PATH, "email=a&email=b", IP).orElseThrow();
        assertThat(both).isNotEqualTo(lookup("GET", PATH, "email=a", IP).orElseThrow());
        assertThat(both).isNotEqualTo(lookup("GET", PATH, "email=ab", IP).orElseThrow());
    }

    /**
     * 앱이 email로 읽지 않는 인자를 섞고 진짜 이름의 자리만 옮긴 것이다. 앱은 매번 다른 사람을 조회하므로 매번 다른 값이어야 한다. 마지막 둘은 Java로 디코딩하면
     * 진짜와 가짜가 같은 글자다.
     */
    @ParameterizedTest
    @CsvSource({
        "email, %65mail[]%ff",
        "email, %65mail[]%+1",
        "email, [%65mail]%ff",
        "%65mail[]%01, %65mail[]%+1",
        "[%65mail]%01, [%65mail]%+1",
    })
    void movingTheRealNameAmongFakesIsCountedEachTime(String real, String fake) {
        List<String> people = IntStream.range(0, 100).mapToObj(i -> i + "@b.c").toList();
        assertThat(IntStream.range(0, people.size())
                        .mapToObj(at -> IntStream.range(0, people.size())
                                .mapToObj(i -> (i == at ? real : fake) + "=" + people.get(i))
                                .collect(Collectors.joining("&")))
                        .map(query ->
                                lookup("GET", PATH, query, IP).orElseThrow().valueSha256()))
                .doesNotHaveDuplicates();
    }

    /** 호스트까지 쓴 주소는 끝이 같은 API로 본다. 끝이 겹치는 API가 있으면 조회 값이 있는 것 가운데 더 긴 쪽이다. */
    @ParameterizedTest
    @CsvSource({
        "/users, id=1&name=1, users",
        "/api/users, id=1&name=1, api-users",
        "/api/users, id=1,",
        "/v2/users, id=1,",
        "http://shop.example/users, id=1&name=1, users",
        "http://shop.example/api/users, id=1&name=1, api-users",
        "x:///\\api/users, id=1, users",
        "http://shop.example/, id=1, home",
        "/, id=1, home",
        "/other, id=1,",
    })
    void theLongerPathWins(String path, String query, String api) {
        LookupValues several = new LookupValues(List.of(
                new Endpoint("home", "GET", "/", "id", false, List.of()),
                new Endpoint("users", "GET", "/users", "id", false, List.of()),
                new Endpoint("api-users", "GET", "/api/users", "name", false, List.of())));
        assertThat(several.of(request("GET", path, query, IP, new Request("ALLOW", null, Set.of())))
                        .map(Lookup::api))
                .isEqualTo(Optional.ofNullable(api));
    }

    @ParameterizedTest
    @CsvSource({
        "2001:db8:1:2:3:4:5:6, 2001:db8:1:2:0:0:0:0/64",
        "2001:DB8:1:2::9, 2001:db8:1:2:0:0:0:0/64",
        "::1, 0:0:0:0:0:0:0:0/64",
        "::ffff:192.0.2.1, 192.0.2.1",
        "192.0.2.1, 192.0.2.1",
        "not-an-ip, not-an-ip",
        "1:2, 1:2",
        "host:80, host:80",
    })
    void ipv6IsCountedByNetwork(String ip, String client) {
        assertThat(lookup("GET", PATH, "email=a", ip).orElseThrow().client()).isEqualTo(client);
    }

    /** 앱이 거절한 토큰은 세지 않는다. AWS WAF 로그에는 응답 코드가 없어 그대로 센다. */
    @ParameterizedTest
    @CsvSource({"200, true", "204, true", "304, true", ", true", "302, false", "401, false", "500, false"})
    void accountIsCountedUnlessTheAppRefusedTheToken(Integer status, boolean counted) {
        assertThat(accounts.of(accountRequest("ALLOW", HMAC, status)))
                .isEqualTo(counted ? Optional.of(new Lookup(1, "address-list", IP, HMAC)) : Optional.empty());
    }

    @Test
    void requestWithoutAReadableAccountOrBlockedByTheWafIsNotCounted() {
        assertThat(accounts.of(accountRequest("ALLOW", null, 200))).isEmpty();
        assertThat(accounts.of(accountRequest("BLOCK", HMAC, null))).isEmpty();
    }

    private static Ungrouped accountRequest(String action, String hmac, Integer status) {
        return new Ungrouped(
                1,
                Instant.EPOCH,
                null,
                false,
                "GET",
                "/api/Addresss",
                null,
                IP,
                hmac,
                status,
                new Request(action, null, Set.of()));
    }

    private static List<String> probed(String file) throws IOException {
        return Files.readAllLines(Path.of("../../experiments/probe-lookup-spellings/results/" + file));
    }

    /** @param request {@code GET /path?query} */
    private Optional<Lookup> lookup(String request) {
        String[] line = request.split(" ", 2);
        String[] uri = line[1].split("\\?", 2);
        return lookup(line[0], uri[0], uri[1], IP);
    }

    private Optional<Lookup> lookup(String method, String path, String query, String ip) {
        return values.of(request(method, path, query, ip, new Request("ALLOW", null, Set.of())));
    }

    private static Ungrouped request(String method, String path, String query, String ip, Request rules) {
        return new Ungrouped(1, Instant.EPOCH, null, false, method, path, query, ip, null, null, rules);
    }
}
