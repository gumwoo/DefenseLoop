package io.github.gumwoo.defenseloop;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpRequest.BodyPublishers;
import java.net.http.HttpResponse;
import java.net.http.HttpResponse.BodyHandlers;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * 콘솔이 하는 것처럼 실제 HTTP로 로그인하고 로그아웃한다.
 *
 * <p>세션 쿠키는 Secure라 HttpClient의 쿠키 저장소가 http로 보내지 않는다. 그래서 직접 넣는다(브라우저는 localhost를 안전한 출처로 본다).
 */
public final class ConsoleLogin {

    /** scripts/console-login.py와 같은 방법으로 만든 테스트 전용 값. salt는 0x00..0x0f다. */
    public static final String PASSWORD = "correct horse battery staple";

    public static final String PASSWORD_HASH =
            "000102030405060708090a0b0c0d0e0f7b8ad24392905caa0cc9ebb5b45a445371cca3ab69958986ede276f3458f73fa";

    private static final JsonMapper JSON = new JsonMapper();

    private final HttpClient http = HttpClient.newHttpClient();
    private final URI session;
    private String cookie = "";

    public ConsoleLogin(String origin) {
        this.session = URI.create(origin + "/api/session");
    }

    public String cookie() {
        return cookie;
    }

    /** GET /api/session의 본문. */
    public JsonNode state() throws IOException, InterruptedException {
        HttpResponse<String> response = send(HttpRequest.newBuilder(session).GET());
        assertThat(response.statusCode()).isEqualTo(200);
        return JSON.readTree(response.body());
    }

    public int login(String id, String password) throws IOException, InterruptedException {
        return send(withCsrf(HttpRequest.newBuilder(session))
                        .header("Content-Type", "application/x-www-form-urlencoded")
                        .POST(BodyPublishers.ofString("username=" + id + "&password=" + password.replace(' ', '+'))))
                .statusCode();
    }

    public int logout() throws IOException, InterruptedException {
        return send(withCsrf(HttpRequest.newBuilder(session)).DELETE()).statusCode();
    }

    public HttpRequest.Builder withCsrf(HttpRequest.Builder request) throws IOException, InterruptedException {
        JsonNode csrf = state().get("csrf");
        return request.header(csrf.get("header").asString(), csrf.get("token").asString());
    }

    /** 지금의 세션 쿠키를 붙여 보내고, 받은 쿠키를 기억한다. */
    public HttpResponse<String> send(HttpRequest.Builder request) throws IOException, InterruptedException {
        HttpResponse<String> response =
                http.send(request.header("Cookie", cookie).build(), BodyHandlers.ofString());
        response.headers()
                .firstValue("Set-Cookie")
                .ifPresent(header -> cookie = header.substring(0, header.indexOf(';')));
        return response;
    }
}
