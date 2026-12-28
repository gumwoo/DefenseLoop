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
import java.util.Optional;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

/** 요청에서 조회 값을 뽑는 규칙. docs/design/lookup-incident.md. */
class LookupValuesTest {

    private static final String PATH = "/rest/user/security-question";
    private static final String IP = "192.0.2.1";

    private final LookupValues values =
            new LookupValues(List.of(new Endpoint("security-question", "GET", PATH, "email")));

    /** 로컬의 Juice Shop에 보내 모두 같은 답을 받았거나, Coraza를 거쳐 앱에 같은 요청으로 간 것이다. 역슬래시는 주소 끝에 #이 있을 때만 답했다. */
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
        List<String> answered =
                Files.readAllLines(Path.of("../../experiments/probe-lookup-spellings/results/answered.txt"));
        assertThat(answered).hasSizeGreaterThan(900);
        assertThat(answered).allSatisfy(request -> {
            String[] line = request.split(" ", 2);
            String[] uri = line[1].split("\\?", 2);
            assertThat(lookup(line[0], uri[0], uri[1], IP)).as(request).isPresent();
        });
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

    private Optional<Lookup> lookup(String method, String path, String query, String ip) {
        return values.of(request(method, path, query, ip, new Request("ALLOW", null, Set.of())));
    }

    private static Ungrouped request(String method, String path, String query, String ip, Request rules) {
        return new Ungrouped(1, Instant.EPOCH, null, false, method, path, query, ip, rules);
    }
}
