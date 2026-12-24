package io.github.gumwoo.defenseloop.analysis;

import com.networknt.schema.InputFormat;
import com.networknt.schema.Schema;
import com.networknt.schema.SchemaRegistry;
import com.networknt.schema.dialect.Dialects;
import io.github.gumwoo.defenseloop.contract.AnalysisRequest;
import io.github.gumwoo.defenseloop.contract.AnalysisResponse;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Objects;
import java.util.stream.Stream;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.MediaType;
import org.springframework.http.client.ClientHttpResponse;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.web.client.ResourceAccessException;
import org.springframework.web.client.RestClient;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** 분석 에이전트에게 사건 하나를 묻는다. 한 번만 부른다. 형식은 contracts/의 analysis-request, analysis-response, analysis-failure다. */
final class AgentClient {

    sealed interface Reply {}

    /** 모델이 답했다. 답이 계약에 맞는지는 보지 않았다. */
    record Answered(AnalysisResponse response) implements Reply {}

    /**
     * 답을 받지 못했다.
     *
     * @param reason 이유 코드. 모델이나 요청을 보낸 쪽이 쓴 글이 들어가지 않는다
     * @param refused 같은 사건을 다시 보내도 같다
     */
    record NoAnswer(String reason, boolean refused) implements Reply {}

    static final int MAX_BYTES = 1024 * 1024;
    static final String UNREACHABLE = "AGENT_UNREACHABLE";
    static final String UNEXPECTED = "AGENT_UNEXPECTED_RESPONSE";

    private static final Logger log = LoggerFactory.getLogger(AgentClient.class);
    private static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(5);
    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final Schema RESPONSE = schema("analysis-response");
    private static final Schema FAILURE = schema("analysis-failure");

    private final RestClient http;
    private final URI analyze;

    /** @param timeout 응답을 다 받을 때까지의 시간. 에이전트가 모델을 기다리는 시간보다 길어야 다음 시도와 겹치지 않는다 */
    AgentClient(URI url, Duration timeout) {
        JdkClientHttpRequestFactory requests = new JdkClientHttpRequestFactory(HttpClient.newBuilder()
                // 기본값(HTTP/2)이면 암호화하지 않은 연결에서 HTTP/2로 바꾸자는 헤더를 붙인다. 에이전트의 서버는 HTTP/1.1만 안다.
                .version(HttpClient.Version.HTTP_1_1)
                .connectTimeout(CONNECT_TIMEOUT)
                .followRedirects(HttpClient.Redirect.NEVER)
                .build());
        requests.setReadTimeout(timeout);
        this.http = RestClient.builder().requestFactory(requests).build();
        this.analyze = url.resolve("/analyze");
    }

    Reply ask(AnalysisRequest request) {
        try {
            return http.post()
                    .uri(analyze)
                    .contentType(MediaType.APPLICATION_JSON)
                    .body(JSON.writeValueAsBytes(request))
                    .exchange((sent, response) -> read(response));
        } catch (ResourceAccessException e) {
            log.warn("분석 에이전트의 응답을 받지 못했다", e);
            return new NoAnswer(UNREACHABLE, false);
        }
    }

    private static Reply read(ClientHttpResponse response) throws IOException {
        int status = response.getStatusCode().value();
        // 여기서 닫지 않으면 RestClient가 응답을 닫으면서 남은 본문을 끝까지 받는다.
        try (InputStream in = response.getBody()) {
            byte[] body = in.readNBytes(MAX_BYTES + 1);
            if (body.length <= MAX_BYTES) {
                JsonNode root = JSON.readTree(body);
                if (status == 200 && RESPONSE.validate(root).isEmpty()) {
                    AnalysisResponse answer = JSON.treeToValue(root, AnalysisResponse.class);
                    if (storable(answer)) {
                        return new Answered(answer);
                    }
                } else if ((status == 422 || status == 503)
                        && FAILURE.validate(root).isEmpty()) {
                    return new NoAnswer(root.path("reason").asString(), status == 422);
                }
            }
        } catch (JacksonException e) {
            // 아래에서 형식이 다른 응답으로 다룬다. 예외에는 응답의 일부가 들어 있어 남기지 않는다.
        }
        log.warn("분석 에이전트의 응답이 계약과 다르다. HTTP {}", status);
        return new NoAnswer(UNEXPECTED, false);
    }

    /** PostgreSQL은 U+0000이나 짝이 없는 서로게이트를 넣지 못한다. 넘기면 기록하다 실패해 같은 시도를 되풀이한다. 모델이 쓴 output은 {@link AnalysisIntake}가 바꿔서 넣는다. */
    private static boolean storable(AnalysisResponse answer) {
        return Stream.concat(
                        Stream.of(
                                answer.getModel(),
                                answer.getPromptVersion(),
                                answer.getKnowledgeSnapshot(),
                                answer.getFinishReason()),
                        answer.getKnowledgeIds().stream())
                .filter(Objects::nonNull)
                .allMatch(text -> text.indexOf('\0') < 0
                        && StandardCharsets.UTF_8.newEncoder().canEncode(text));
    }

    private static Schema schema(String contract) {
        try (InputStream in = AgentClient.class.getResourceAsStream("/contracts/" + contract + ".schema.json")) {
            String schema = new String(Objects.requireNonNull(in, contract).readAllBytes(), StandardCharsets.UTF_8);
            return SchemaRegistry.withDialect(Dialects.getDraft202012()).getSchema(schema, InputFormat.JSON);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }
}
