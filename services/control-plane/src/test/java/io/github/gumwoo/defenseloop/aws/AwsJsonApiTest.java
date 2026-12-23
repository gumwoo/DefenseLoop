package io.github.gumwoo.defenseloop.aws;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.sun.net.httpserver.Headers;
import com.sun.net.httpserver.HttpServer;
import io.github.gumwoo.defenseloop.LoopbackServer;
import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import software.amazon.awssdk.auth.credentials.AwsSessionCredentials;
import software.amazon.awssdk.auth.credentials.StaticCredentialsProvider;

class AwsJsonApiTest {

    private final List<Headers> received = new ArrayList<>();
    private final List<String> bodies = new ArrayList<>();
    private int status = 200;
    private String answer = "{\"LockToken\":\"t1\",\"FieldTheSdkDoesNotKnow\":1}";

    private final HttpServer server = LoopbackServer.start(exchange -> {
        try (exchange) {
            received.add(exchange.getRequestHeaders());
            bodies.add(new String(exchange.getRequestBody().readAllBytes()));
            byte[] body = answer.getBytes();
            exchange.sendResponseHeaders(status, body.length);
            exchange.getResponseBody().write(body);
        }
    });
    private final AwsJsonApi api = new AwsJsonApi(
            URI.create("http://localhost:" + server.getAddress().getPort() + "/"),
            "wafv2",
            "AWSWAF_20190729",
            "ap-northeast-2",
            StaticCredentialsProvider.create(AwsSessionCredentials.create("AKIDEXAMPLE", "secret-value", "session")));

    @AfterEach
    void stop() {
        server.stop(0);
    }

    /** 서명 값이 맞는지는 AWS만 안다. 실제 AWS에 보낸 확인은 docs/design/waf-adapter.md에 적었다. */
    @Test
    void sendsASignedRequestAndReturnsTheResponseAsIs() {
        assertThat(api.call("GetWebACL", Map.of("Name", "lab-acl")).toString()).isEqualTo(answer);

        Headers headers = received.getFirst();
        assertThat(headers.getFirst("X-Amz-Target")).isEqualTo("AWSWAF_20190729.GetWebACL");
        assertThat(headers.getFirst("Content-Type")).isEqualTo("application/x-amz-json-1.1");
        assertThat(headers.getFirst("X-Amz-Security-Token")).isEqualTo("session");
        assertThat(headers.getFirst("Authorization"))
                .startsWith("AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/")
                .contains("/ap-northeast-2/wafv2/aws4_request")
                .doesNotContain("secret-value");
        assertThat(bodies).containsExactly("{\"Name\":\"lab-acl\"}");
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', textBlock = """
            400 | {"__type":"WAFOptimisticLockException","Message":"m"}                   | WAFOptimisticLockException | true
            400 | {"__type":"com.amazonaws.wafv2#WAFInvalidParameterException"}           | WAFInvalidParameterException | true
            400 | {"__type":"a.b#WAFOptimisticLockException:http://a.b/c#d"}                 | WAFOptimisticLockException | true
            500 | {"__type":"WAFInternalErrorException"}                                  | WAFInternalErrorException | false
            502 | <html>bad gateway</html>                                                | UnknownError | false
            403 | {"__type":"not a name <script>"}                                        | UnknownError | true
            """)
    void tellsWhyAwsRefusedAndNeverRetries(int code, String body, String name, boolean rejected) {
        status = code;
        answer = body;

        assertThatThrownBy(() -> api.call("UpdateWebACL", Map.of()))
                .isInstanceOfSatisfying(AwsApiException.class, e -> {
                    assertThat(e.code()).isEqualTo(name);
                    assertThat(e.rejected()).isEqualTo(rejected);
                });
        assertThat(received).hasSize(1);
    }
}
