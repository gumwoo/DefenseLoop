package io.github.gumwoo.defenseloop.waflog;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

import com.sun.net.httpserver.Headers;
import com.sun.net.httpserver.HttpServer;
import io.github.gumwoo.defenseloop.LoopbackServer;
import java.io.IOException;
import java.net.URI;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Properties;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.config.YamlPropertiesFactoryBean;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.core.io.ClassPathResource;
import org.springframework.core.io.Resource;
import org.springframework.core.io.support.PathMatchingResourcePatternResolver;
import org.springframework.test.util.ReflectionTestUtils;
import software.amazon.awssdk.auth.credentials.DefaultCredentialsProvider;
import software.amazon.awssdk.auth.credentials.ProfileCredentialsProvider;

class AwsWafLogsConfigurationTest {

    private static final String PREFIX = "defenseloop.waflog.aws-waf.";

    private final ApplicationContextRunner context = new ApplicationContextRunner()
            .withUserConfiguration(AwsWafLogsConfiguration.class)
            .withBean(WafLogIngest.class, () -> mock(WafLogIngest.class))
            .withPropertyValues(
                    "defenseloop.waflog.account.key=test-account-key-0123456789",
                    "defenseloop.waflog.account.claim=data.id");

    private final ApplicationContextRunner aws = context.withPropertyValues(
            PREFIX + "asset-id=asset-aws", PREFIX + "region=ap-northeast-2", PREFIX + "log-group=aws-waf-logs-lab");

    /** 로그 폭주 시험의 설정(application-flood.yaml)과 같다. */
    private final ApplicationContextRunner flood = context.withPropertyValues(
            PREFIX + "asset-id=asset-flood-waf",
            PREFIX + "region=ap-northeast-2",
            PREFIX + "log-group=aws-waf-logs-flood",
            PREFIX + "test-endpoint=http://127.0.0.1:18100/");

    @Test
    void createsTheSourceOnlyWhenConfigured() {
        context.run(without -> assertThat(without).hasNotFailed().doesNotHaveBean(WafLogSource.class));

        aws.run(with -> assertThat(with.getBean(WafLogSource.class).assetId()).isEqualTo("asset-aws"));
    }

    @Test
    void readsFromAwsWithRealCredentialsUnlessTesting() {
        aws.run(app -> {
            WafLogSource source = app.getBean(WafLogSource.class);
            assertThat(endpoint(source)).isEqualTo(URI.create("https://logs.ap-northeast-2.amazonaws.com/"));
            assertThat(client(source, "credentials")).isInstanceOf(DefaultCredentialsProvider.class);
        });
        aws.withPropertyValues(PREFIX + "profile=waf-log-reader")
                .run(app -> assertThat(client(app.getBean(WafLogSource.class), "credentials"))
                        .isInstanceOf(ProfileCredentialsProvider.class));
    }

    /** 빈 이름의 프로필을 찾다가 첫 호출에서 실패하지 않게 한다. */
    @Test
    void emptyProfileMeansNoProfile() {
        assertThat(new AwsWafLogsConfiguration.Properties("asset-aws", "ap-northeast-2", "", "aws-waf-logs-lab", null)
                        .profile())
                .isNull();
    }

    @Test
    void failsToStartWithoutTheLogGroup() {
        context.withPropertyValues(PREFIX + "asset-id=asset-aws", PREFIX + "region=ap-northeast-2")
                .run(started ->
                        assertThat(started).getFailure().hasStackTraceContaining(PREFIX + "log-group is required"));
    }

    /** 키 없이 뜨면 여러 계정으로 접근해도 하나도 세지 않으면서 조용히 돈다. */
    @ParameterizedTest
    @CsvSource({
        "key=, key is required",
        "key=too-short, key is required",
        "claim=, claim is required",
        "claim=data..id, claim is required"
    })
    void failsToStartWithoutTheAccountSettings(String setting, String message) {
        aws.withPropertyValues("defenseloop.waflog.account." + setting)
                .run(app ->
                        assertThat(app).getFailure().hasStackTraceContaining("defenseloop.waflog.account." + message));
    }

    /** 이 PC에 진짜 자격 증명이 있어도 시험용 서버로 가는 요청에는 쓰지 않는다. */
    @Test
    void neverSignsATestRequestWithRealCredentials() {
        List<Headers> received = new ArrayList<>();
        HttpServer server = LoopbackServer.start(exchange -> {
            try (exchange) {
                received.add(exchange.getRequestHeaders());
                byte[] body = "{\"events\":[]}".getBytes();
                exchange.sendResponseHeaders(200, body.length);
                exchange.getResponseBody().write(body);
            }
        });
        try {
            flood.withPropertyValues(PREFIX + "test-endpoint=http://127.0.0.1:"
                            + server.getAddress().getPort() + "/")
                    // SDK는 자격 증명을 여기서 가장 먼저 찾는다.
                    .withSystemProperties(
                            "aws.accessKeyId=AKIDREAL",
                            "aws.secretAccessKey=real-secret",
                            "aws.sessionToken=real-session")
                    .run(app -> {
                        WafLogSource source = app.getBean(WafLogSource.class);
                        assertThat(endpoint(source)).hasHost("127.0.0.1"); // 아니면 부르지 않는다. 진짜 AWS에 닿는다.
                        source.collect(Duration.ZERO);
                    });
        } finally {
            server.stop(0);
        }

        assertThat(received).singleElement().satisfies(headers -> {
            assertThat(headers.getFirst("Authorization")).startsWith("AWS4-HMAC-SHA256 Credential=flood-test/");
            assertThat(headers.values().toString()).doesNotContain("AKIDREAL", "real-session");
        });
    }

    /** 이 PC의 정해진 꼴만 받는다. 이름은 다른 곳을 가리킬 수 있어 localhost도 받지 않는다. */
    @ParameterizedTest
    @ValueSource(
            strings = {
                "",
                "http://localhost:18100/",
                "https://127.0.0.1:18100/",
                "http://127.0.0.1:18100",
                "http://127.0.0.1/",
                "http://127.0.0.1:18100/other",
                "http://127.0.0.1:18100@example.com/",
                "http://127.0.0.1.example.com:18100/",
                "http://127a0b0c1:18100/",
                "https://logs.ap-northeast-2.amazonaws.com/"
            })
    void refusesATestEndpointThatIsNotOnThisComputer(String endpoint) {
        flood.withPropertyValues(PREFIX + "test-endpoint=" + endpoint)
                .run(app -> assertThat(app)
                        .getFailure()
                        .hasStackTraceContaining(PREFIX + "test-endpoint must be http://127.0.0.1:<port>/"));
    }

    /** 진짜 WAF의 설정에 시험용 주소가 섞이면, 진짜 로그를 읽지 않으면서 떠 있게 된다. */
    @ParameterizedTest
    @ValueSource(strings = {"log-group=aws-waf-logs-lab", "asset-id=asset-aws-waf", "profile=waf-log-reader"})
    void refusesATestEndpointAmongRealSettings(String real) {
        String name = real.substring(0, real.indexOf('='));
        flood.withPropertyValues(PREFIX + real)
                .run(app -> assertThat(app)
                        .getFailure()
                        .hasStackTraceContaining(PREFIX + "test-endpoint")
                        .hasStackTraceContaining(name));
    }

    @Test
    void onlyTheFloodProfileReadsFromATestServer() throws IOException {
        List<String> withTestEndpoint = new ArrayList<>();
        List<String> withTestAsset = new ArrayList<>();
        for (Resource file : new PathMatchingResourcePatternResolver().getResources("classpath*:application*.yaml")) {
            Properties settings = yaml(file);
            if (settings.containsKey(PREFIX + "test-endpoint")) {
                withTestEndpoint.add(file.getFilename());
            }
            if (settings.containsValue("asset-flood-waf")) {
                withTestAsset.add(file.getFilename());
            }
        }
        assertThat(withTestEndpoint).containsExactly("application-flood.yaml");
        assertThat(withTestAsset).containsExactly("application-flood.yaml");
    }

    @Test
    void floodProfileWatchesTheTestAssetAndNothingReal() {
        Properties settings = yaml(new ClassPathResource("application-flood.yaml"));

        assertThat(settings)
                .containsEntry("defenseloop.detection.enabled", true)
                .containsEntry("defenseloop.detection.waf-asset-id", "asset-flood-waf");
        assertThat(settings.keySet()).noneMatch(name -> name.toString().startsWith("defenseloop.execution"));
        // 진짜 로그와 한 DB에 들어가면 가짜 로그가 진짜 WAF의 사건으로 묶인다.
        assertThat(settings.getProperty("spring.datasource.url"))
                .startsWith("${FLOOD_DB_URL:")
                .doesNotContain("${DB_URL");
        context.withPropertyValues(settings.entrySet().stream()
                        .map(setting -> setting.getKey() + "=" + setting.getValue())
                        .toArray(String[]::new))
                .run(app -> {
                    WafLogSource source = app.getBean(WafLogSource.class);
                    assertThat(source.assetId()).isEqualTo("asset-flood-waf");
                    assertThat(endpoint(source)).isEqualTo(URI.create("http://127.0.0.1:18100/"));
                });
    }

    private static URI endpoint(WafLogSource source) {
        return (URI) client(source, "endpoint");
    }

    /** 로그를 읽는 AwsJsonApi의 필드. 진짜 AWS를 부르지 않고 어디에 무엇으로 서명해 보낼지 본다. */
    private static Object client(WafLogSource source, String field) {
        return ReflectionTestUtils.getField(ReflectionTestUtils.getField(source, "logs"), field);
    }

    private static Properties yaml(Resource file) {
        YamlPropertiesFactoryBean yaml = new YamlPropertiesFactoryBean();
        yaml.setResources(file);
        return yaml.getObject();
    }
}
