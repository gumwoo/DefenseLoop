package io.github.gumwoo.defenseloop.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import io.github.gumwoo.defenseloop.ConsoleLogin;
import io.github.gumwoo.defenseloop.TestcontainersConfiguration;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpRequest.BodyPublishers;
import java.net.http.HttpResponse;
import java.net.http.HttpResponse.BodyHandlers;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.web.servlet.MockMvc;

/** 실제 HTTP로 본다. 쿠키 속성, 필터 순서, 오류 응답은 MockMvc와 다를 수 있다. */
@Import(TestcontainersConfiguration.class)
@SpringBootTest(
        webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = {
            // 다른 이름은 이 PC의 이름 풀이에 따라 접속하지 못할 수 있다. 여기서는 127.0.0.1이 "다른 이름"이다.
            "defenseloop.auth.console-host=localhost",
            "defenseloop.auth.accounts[0].id=operator",
            "defenseloop.auth.accounts[0].role=SECURITY_OPERATOR",
            "defenseloop.auth.accounts[0].password-hash=" + ConsoleLogin.PASSWORD_HASH,
            "defenseloop.auth.accounts[1].id=auditor",
            "defenseloop.auth.accounts[1].role=AUDITOR",
            "defenseloop.auth.accounts[1].password-hash=" + ConsoleLogin.PASSWORD_HASH,
            // 콘솔 정적 export 자리. export가 만들지 않는 이름(secret.txt)과 열지 않는 이름(404.html)도 둔다.
            "spring.web.resources.static-locations=classpath:/console-static/",
        })
@AutoConfigureMockMvc
@Timeout(30) // 막혀야 할 SSE가 열리면 본문이 끝나지 않는다. 기다리지 않고 실패하게 한다.
class ConsoleLoginTest {

    @LocalServerPort
    int port;

    @Autowired
    PasswordEncoder encoder;

    @Autowired
    MockMvc mvc;

    private String origin;
    private ConsoleLogin browser;

    @BeforeEach
    void openConsole() {
        origin = "http://localhost:" + port;
        browser = new ConsoleLogin(origin);
    }

    @Test
    void loginGivesTheAccountAndItsRole() throws Exception {
        assertThat(browser.state().has("user")).isFalse();

        assertThat(browser.login("operator", ConsoleLogin.PASSWORD)).isEqualTo(204);

        assertThat(browser.state().get("user").get("id").asString()).isEqualTo("operator");
        assertThat(browser.state().get("user").get("role").asString()).isEqualTo("SECURITY_OPERATOR");
    }

    @ParameterizedTest
    @CsvSource({"operator, wrong", "nobody, correct horse battery staple", "user, correct horse battery staple"})
    void wrongAccountOrPasswordIsRefusedTheSameWay(String id, String password) throws Exception {
        assertThat(browser.login(id, password)).isEqualTo(401);

        assertThat(browser.state().has("user")).isFalse();
    }

    /** 로그인 전에 심어 둔 세션 ID가 로그인한 세션이 되면 안 된다. */
    @Test
    void theSessionIdAndTheCsrfTokenChangeAtLogin() throws Exception {
        browser.state();
        String before = browser.cookie();
        HttpRequest.Builder logoutWithOldToken = browser.withCsrf(HttpRequest.newBuilder(session()));
        browser.login("operator", ConsoleLogin.PASSWORD);

        assertThat(browser.cookie()).isNotEmpty().isNotEqualTo(before);
        assertThat(browser.send(logoutWithOldToken.DELETE()).statusCode()).isEqualTo(403);
        assertThat(browser.state().has("user")).isTrue();
    }

    @Test
    void sessionCookieIsHiddenFromScriptsAndOtherSites() throws Exception {
        HttpResponse<String> response = browser.send(HttpRequest.newBuilder(session()));

        assertThat(response.headers().allValues("Set-Cookie"))
                .singleElement()
                .asString()
                .contains("; Path=/", "; HttpOnly", "; Secure", "; SameSite=Strict")
                .doesNotContain("Domain");
    }

    @Test
    void loggedOutSessionIsUseless() throws Exception {
        browser.login("operator", ConsoleLogin.PASSWORD);
        String cookie = browser.cookie();

        assertThat(browser.logout()).isEqualTo(204);

        HttpRequest withOldCookie = HttpRequest.newBuilder(URI.create(origin + "/api/incidents/events"))
                .header("Cookie", cookie)
                .build();
        assertThat(HttpClient.newHttpClient()
                        .send(withOldCookie, BodyHandlers.ofString())
                        .statusCode())
                .isEqualTo(401);
    }

    @Test
    void logoutAndLoginNeedTheCsrfToken() throws Exception {
        browser.login("operator", ConsoleLogin.PASSWORD);

        assertThat(browser.send(HttpRequest.newBuilder(session()).DELETE()).statusCode())
                .isEqualTo(403);
        assertThat(browser.send(HttpRequest.newBuilder(session())
                                .header("Content-Type", "application/x-www-form-urlencoded")
                                .POST(BodyPublishers.ofString("username=auditor&password=x")))
                        .statusCode())
                .isEqualTo(403);
        assertThat(browser.state().get("user").get("id").asString()).isEqualTo("operator");
    }

    /** 상태를 바꾸는 요청도 같다. 만들면 다른 페이지가 보내는 요청마다 30분짜리 세션이 쌓인다. */
    @ParameterizedTest
    @CsvSource({
        "POST, /api/session",
        "DELETE, /api/session",
        "POST, /api/response-plans/00000000-0000-0000-0000-000000000000/approve",
        "PUT, /api/anything",
        "PATCH, /"
    })
    void rejectedChangesMakeNoSession(String method, String path) throws Exception {
        HttpResponse<String> response =
                browser.send(HttpRequest.newBuilder(URI.create(origin + path)).method(method, BodyPublishers.noBody()));

        assertThat(response.statusCode()).isEqualTo(403);
        assertThat(response.headers().allValues("Set-Cookie")).isEmpty();
    }

    /**
     * 스트림만 열어 둔 세션은 끝난다. 유휴 시간을 1초로 줄여 본다. 실제 서버는 1분보다 줄일 수 없어 MockMvc로 본다.
     *
     * <p>csrf()는 쓰지 않는다. 같은 컨텍스트의 CsrfFilter 저장소를 테스트용으로 바꿔 두어, 실제 HTTP로 보는 다른 테스트의 결과가 달라진다.
     */
    @Test
    void anIdleSessionEndsWhenItsStreamConnects() throws Exception {
        MockHttpSession session = new MockHttpSession();
        Matcher csrf = Pattern.compile("\"header\":\"([^\"]+)\",\"token\":\"([^\"]+)\"")
                .matcher(mvc.perform(get("/api/session").session(session))
                        .andReturn()
                        .getResponse()
                        .getContentAsString());
        assertThat(csrf.find()).isTrue();
        mvc.perform(post("/api/session")
                        .session(session)
                        .header(csrf.group(1), csrf.group(2))
                        .param("username", "auditor")
                        .param("password", ConsoleLogin.PASSWORD))
                .andExpect(status().isNoContent());
        session.setMaxInactiveInterval(1);
        Thread.sleep(1_100);

        mvc.perform(get("/api/incidents/events").session(session).accept(MediaType.TEXT_EVENT_STREAM))
                .andExpect(status().isUnauthorized());

        assertThat(session.isInvalid()).isTrue();
    }

    @ParameterizedTest
    @ValueSource(strings = {"/api/incidents/events", "/api/anything", "/login", "/error"})
    void nothingButTheSessionIsOpenWithoutLogin(String path) throws Exception {
        HttpResponse<String> response = browser.send(HttpRequest.newBuilder(URI.create(origin + path)));

        assertThat(response.statusCode()).isEqualTo(401);
        // 거절한 요청마다 세션을 만들지 않는다.
        assertThat(response.headers().allValues("Set-Cookie")).isEmpty();

        // 로그인하지 않은 세션이 있어도 같다.
        browser.state();
        assertThat(browser.send(HttpRequest.newBuilder(URI.create(origin + path)))
                        .statusCode())
                .isEqualTo(401);
    }

    /** 로그인 화면도 콘솔 정적 파일이라 로그인 없이 받는다. 있는 파일이라도 export가 만드는 이름이 아니면 열지 않는다. */
    @ParameterizedTest
    @CsvSource({
        "/, 200",
        "/index.html, 200",
        "/__next._tree.txt, 200",
        "/_next/static/console.css, 200",
        "/secret.txt, 401",
        "/404.html, 401"
    })
    void onlyConsoleFilesAreOpenWithoutLogin(String path, int expected) throws Exception {
        HttpResponse<String> response = browser.send(HttpRequest.newBuilder(URI.create(origin + path)));

        assertThat(response.statusCode()).isEqualTo(expected);
        assertThat(response.headers().allValues("Set-Cookie")).isEmpty();
    }

    @Test
    void consoleFilesAreReadOnly() throws Exception {
        browser.login("operator", ConsoleLogin.PASSWORD);

        assertThat(browser.send(browser.withCsrf(
                                HttpRequest.newBuilder(URI.create(origin + "/")).POST(BodyPublishers.noBody())))
                        .statusCode())
                .isEqualTo(403);
    }

    /** 404는 접근 규칙을 지나 대응안이나 사건을 찾았다는 뜻이다. */
    @ParameterizedTest
    @CsvSource({
        "operator, approve, 404",
        "operator, reject, 404",
        "operator, close, 404",
        "auditor, approve, 403",
        "auditor, reject, 403",
        "auditor, close, 403",
        "operator, rollback, 403"
    })
    void onlyTheOperatorDecides(String account, String decision, int expected) throws Exception {
        browser.login(account, ConsoleLogin.PASSWORD);

        assertThat(browser.send(browser.withCsrf(decisionRequest(decision))).statusCode())
                .isEqualTo(expected);
        // 토큰이 없으면 역할과 상관없이 거절한다.
        assertThat(browser.send(decisionRequest(decision)).statusCode()).isEqualTo(403);
    }

    @Test
    void decisionWithoutLoginIsRefused() throws Exception {
        assertThat(browser.send(browser.withCsrf(decisionRequest("approve"))).statusCode())
                .isEqualTo(401);
    }

    /** 실습 앱과 이름이 같은 주소에서 로그인하면 쿠키가 실습 앱에도 간다. DNS rebinding으로 온 요청도 여기서 막힌다. */
    @Test
    void otherHostNamesCannotReachTheConsole() throws Exception {
        browser.login("operator", ConsoleLogin.PASSWORD);
        ConsoleLogin otherName = new ConsoleLogin("http://127.0.0.1:" + port);

        for (String path : List.of("/api/session", "/api/incidents/events", "/")) {
            for (String method : List.of("GET", "POST", "DELETE")) {
                HttpResponse<String> response =
                        otherName.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path))
                                .method(method, BodyPublishers.noBody())
                                .header("X-Forwarded-Host", "localhost")
                                .header("Forwarded", "host=localhost"));
                assertThat(response.statusCode()).as(method + path).isEqualTo(403);
                assertThat(response.headers().allValues("Set-Cookie"))
                        .as(method + path)
                        .isEmpty();
            }
        }
    }

    /** 헬스 체크와 Prometheus는 Pod IP로 부른다. prometheus는 레지스트리를 아직 넣지 않아 404다. env는 열지 않았다. */
    @ParameterizedTest
    @CsvSource({"/actuator/health, 200", "/actuator/prometheus, 404", "/actuator/env, 404"})
    void monitoringNeedsNeitherLoginNorTheConsoleHost(String path, int expected) throws Exception {
        HttpResponse<String> response = HttpClient.newHttpClient()
                .send(
                        HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path))
                                .build(),
                        BodyHandlers.ofString());

        assertThat(response.statusCode()).isEqualTo(expected);
        assertThat(response.headers().allValues("Set-Cookie")).isEmpty();
    }

    /** 상태를 바꾸는 메서드에서도 세션을 만들지 않는다. CSRF 검사가 끼면 토큰을 두려고 세션 쿠키를 만든다. */
    @ParameterizedTest
    @ValueSource(strings = {"POST", "PUT", "DELETE"})
    void monitoringNeverCreatesASession(String method) throws Exception {
        HttpResponse<String> response = HttpClient.newHttpClient()
                .send(
                        HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/actuator/health"))
                                .method(method, BodyPublishers.noBody())
                                .build(),
                        BodyHandlers.ofString());

        assertThat(response.headers().allValues("Set-Cookie")).isEmpty();
    }

    /** 비밀번호는 출력하지 않는다. 터미널 기록에 남기 때문이다. */
    @Test
    void scriptPrintsOnlyAHashThatMatchesThePassword() throws Exception {
        String password = "test-only-password-of-the-script";
        ScriptRun run = runScript(password + "\n" + password + "\n");

        assertThat(run.exitCode()).as(run.output()).isZero();
        assertThat(run.output()).doesNotContain(password);
        Matcher hash = Pattern.compile("CONSOLE_OPERATOR_PASSWORD_HASH=(\\S+)").matcher(run.output());
        assertThat(hash.find()).as(run.output()).isTrue();
        assertThat(encoder.matches(password, hash.group(1))).isTrue();
        assertThat(new AuthProperties.Account("operator", hash.group(1), Role.SECURITY_OPERATOR))
                .isNotNull();
    }

    /** 19자, 그리고 두 번째에 잘못 친 경우. */
    @ParameterizedTest
    @CsvSource({"nineteen-characters, nineteen-characters", "long-enough-password-1, long-enough-password-2"})
    void scriptRefusesAShortOrMistypedPassword(String first, String second) throws Exception {
        ScriptRun run = runScript(first + "\n" + second + "\n");

        assertThat(run.exitCode()).as(run.output()).isNotZero();
        assertThat(run.output()).doesNotContain("PASSWORD_HASH=");
    }

    private record ScriptRun(int exitCode, String output) {}

    private static ScriptRun runScript(String input) throws Exception {
        String python = System.getProperty("os.name").startsWith("Windows") ? "python" : "python3";
        Process process = new ProcessBuilder(python, "scripts/console-login.py", "operator")
                .directory(Path.of("../..").toFile())
                .redirectErrorStream(true)
                .start();
        try (var stdin = process.getOutputStream()) {
            stdin.write(input.getBytes(StandardCharsets.UTF_8));
        }
        String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.ISO_8859_1);
        return new ScriptRun(process.waitFor(), output);
    }

    @ParameterizedTest
    @CsvSource({"system:analysis", "Operator", "''"})
    void accountIdCannotLookLikeAnotherActor(String id) {
        assertThatThrownBy(() -> new AuthProperties.Account(id, ConsoleLogin.PASSWORD_HASH, Role.SECURITY_OPERATOR))
                .isInstanceOf(IllegalArgumentException.class);
    }

    /** 해시 자리에 비밀번호를 넣은 실수가 로그에 남지 않아야 한다. */
    @Test
    void plainPasswordInPlaceOfTheHashIsRefusedWithoutPrintingIt() {
        assertThatThrownBy(() -> new AuthProperties.Account("operator", "my-password", Role.SECURITY_OPERATOR))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("console-login")
                .message()
                .doesNotContain("my-password");
    }

    private URI session() {
        return URI.create(origin + "/api/session");
    }

    private HttpRequest.Builder decisionRequest(String decision) {
        // 승인·반려는 대응안에, 닫기는 사건에 한다.
        String subject = decision.equals("close") ? "incidents" : "response-plans";
        return HttpRequest.newBuilder(URI.create(origin + "/api/" + subject + "/" + UUID.randomUUID() + "/" + decision))
                .header("Content-Type", "application/json")
                .POST(BodyPublishers.ofString("{\"reason\":\"ok\"}"));
    }
}
