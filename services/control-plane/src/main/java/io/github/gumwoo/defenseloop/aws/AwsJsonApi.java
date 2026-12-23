package io.github.gumwoo.defenseloop.aws;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.time.Duration;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.springframework.http.client.ClientHttpResponse;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.web.client.RestClient;
import software.amazon.awssdk.auth.credentials.AwsCredentialsProvider;
import software.amazon.awssdk.auth.credentials.DefaultCredentialsProvider;
import software.amazon.awssdk.auth.credentials.ProfileCredentialsProvider;
import software.amazon.awssdk.http.ContentStreamProvider;
import software.amazon.awssdk.http.SdkHttpMethod;
import software.amazon.awssdk.http.SdkHttpRequest;
import software.amazon.awssdk.http.auth.aws.signer.AwsV4HttpSigner;
import software.amazon.awssdk.http.auth.spi.signer.SignedRequest;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * AWS의 JSON 1.1 API 하나. 서명은 AWS SDK로 하고, 요청과 응답은 타입으로 바꾸지 않은 JSON 그대로 주고받는다(docs/adr/ADR-004-aws-raw-json.md).
 *
 * <p>스스로 다시 시도하지 않는다. 응답을 잃은 변경 요청을 다시 보내면, 첫 번째가 반영됐어도 "다른 변경이 끼어들었다"는 답을 받는다.
 */
public final class AwsJsonApi {

    /** 호출 하나의 최대 시간. KubernetesClient와 같은 값이고 이유도 같다. */
    private static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(3);

    private static final Duration READ_TIMEOUT = Duration.ofSeconds(7);
    /** 이름 앞에 네임스페이스(#)가, 뒤에 주소(:)가 붙을 수 있다. */
    private static final Pattern ERROR_NAME = Pattern.compile("(?:[^#:]*#)?([A-Za-z]+)(?::.*)?");

    private static final JsonMapper JSON = JsonMapper.builder().build();

    private final URI endpoint;
    private final String service;
    private final String targetPrefix;
    private final String region;
    private final AwsCredentialsProvider credentials;
    private final AwsV4HttpSigner signer = AwsV4HttpSigner.create();
    private final RestClient http;

    /**
     * @param service 서명에 쓰는 서비스 이름
     * @param targetPrefix X-Amz-Target에서 동작 이름 앞에 오는 값
     */
    public AwsJsonApi(
            URI endpoint, String service, String targetPrefix, String region, AwsCredentialsProvider credentials) {
        this.endpoint = endpoint;
        this.service = service;
        this.targetPrefix = targetPrefix;
        this.region = region;
        this.credentials = credentials;
        JdkClientHttpRequestFactory requests = new JdkClientHttpRequestFactory(
                HttpClient.newBuilder().connectTimeout(CONNECT_TIMEOUT).build());
        requests.setReadTimeout(READ_TIMEOUT);
        this.http = RestClient.builder().requestFactory(requests).build();
    }

    /** @param profile AWS 설정 파일의 프로필. null이면 SDK가 정한 순서로 찾는다(EKS에서는 Pod Identity) */
    public static AwsJsonApi wafv2(String region, String profile) {
        return create("wafv2", "AWSWAF_20190729", region, profile);
    }

    /** CloudWatch Logs. @param profile {@link #wafv2}와 같다 */
    public static AwsJsonApi logs(String region, String profile) {
        return create("logs", "Logs_20140328", region, profile);
    }

    private static AwsJsonApi create(String service, String targetPrefix, String region, String profile) {
        return new AwsJsonApi(
                URI.create("https://" + service + "." + region + ".amazonaws.com/"),
                service,
                targetPrefix,
                region,
                profile == null
                        ? DefaultCredentialsProvider.builder().build()
                        : ProfileCredentialsProvider.create(profile));
    }

    /** @throws AwsApiException AWS가 오류로 답한 경우. 그 밖의 예외는 요청이 처리됐는지 알 수 없다는 뜻이다 */
    public JsonNode call(String operation, Object request) {
        byte[] body = JSON.writeValueAsBytes(request);
        SdkHttpRequest unsigned = SdkHttpRequest.builder()
                .method(SdkHttpMethod.POST)
                .uri(endpoint)
                .putHeader("Content-Type", "application/x-amz-json-1.1")
                .putHeader("X-Amz-Target", targetPrefix + "." + operation)
                .build();
        SignedRequest signed = signer.sign(sign -> sign.identity(credentials.resolveCredentials())
                .request(unsigned)
                .payload(ContentStreamProvider.fromByteArray(body))
                .putProperty(AwsV4HttpSigner.SERVICE_SIGNING_NAME, service)
                .putProperty(AwsV4HttpSigner.REGION_NAME, region));
        return http.post()
                .uri(endpoint)
                .headers(headers -> signed.request().forEachHeader((name, values) -> {
                    if (!name.equalsIgnoreCase("Host")) { // HTTP 클라이언트가 같은 값으로 붙인다. 직접 넣는 것은 받지 않는다.
                        headers.addAll(name, values);
                    }
                }))
                .body(body)
                .exchange((sent, response) -> read(operation, response));
    }

    private static JsonNode read(String operation, ClientHttpResponse response) throws IOException {
        int status = response.getStatusCode().value();
        byte[] body = response.getBody().readAllBytes();
        if (status == 200) {
            return JSON.readTree(body);
        }
        String code = "UnknownError";
        String message = "";
        try {
            JsonNode error = JSON.readTree(body);
            Matcher name = ERROR_NAME.matcher(error.path("__type").asString(""));
            code = name.matches() ? name.group(1) : code;
            message = error.path("message").asString(error.path("Message").asString(""));
        } catch (RuntimeException notJson) {
            // 앞단의 프록시가 HTML로 답한 경우 등. 상태 코드만으로 알린다.
        }
        throw new AwsApiException(operation, status, code, message);
    }
}
