package io.github.gumwoo.defenseloop.execution;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.sun.net.httpserver.Headers;
import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;
import java.io.InputStream;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLHandshakeException;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.autoconfigure.ssl.SslAutoConfiguration;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.core.env.MapPropertySource;

/** 설정으로 만든 어댑터가 실행기 토큰을 API 서버에만, 그것도 CA가 맞는 서버에만 보내는지 본다. */
class CorazaConfigurationTest {

    private static final char[] PASSWORD = "changeit".toCharArray();

    @TempDir
    Path dir;

    private final List<String> authorizations = new CopyOnWriteArrayList<>();
    private HttpsServer server;

    @BeforeEach
    void startServer() throws Exception {
        KeyStore keys = selfSigned("server");
        KeyManagerFactory managers = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        managers.init(keys, PASSWORD);
        SSLContext tls = SSLContext.getInstance("TLS");
        tls.init(managers.getKeyManagers(), null, null);
        server = HttpsServer.create(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0), 0);
        server.setHttpsConfigurator(new HttpsConfigurator(tls));
        server.createContext("/api/v1/namespaces/lab/configmaps/coraza-policy", exchange -> {
            authorizations.add(exchange.getRequestHeaders().getFirst("Authorization"));
            byte[] body = "{\"metadata\":{\"resourceVersion\":\"7\"}}".getBytes();
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        server.start();
    }

    @AfterEach
    void stopServer() {
        server.stop(0);
    }

    @Test
    void readsThePolicyWithTheTokenFromAServerOfTheGivenCa() {
        contextWithCa("server").run(context -> {
            WafAdapter adapter = context.getBean(WafAdapter.class);

            assertThat(adapter.assetId()).isEqualTo("asset-coraza");
            assertThat(adapter.read()).isEqualTo(new PolicySnapshot("{}", "7"));
            assertThat(authorizations).containsExactly("Bearer test-token");
        });
    }

    @Test
    void doesNotSendTheTokenToAServerOfAnotherCa() throws Exception {
        selfSigned("other");

        contextWithCa("other").run(context -> {
            WafAdapter adapter = context.getBean(WafAdapter.class);

            assertThatThrownBy(adapter::read).hasStackTraceContaining(SSLHandshakeException.class.getName());
            assertThat(authorizations).isEmpty();
        });
    }

    @Test
    void refusesToSendTheTokenWithoutTls() {
        contextWithCa("server")
                .withPropertyValues("defenseloop.execution.coraza.kubernetes-url=http://127.0.0.1:1")
                .run(context -> assertThat(context.getStartupFailure())
                        .hasStackTraceContaining("must be https")
                        .hasMessageNotContaining("test-token"));
    }

    /** 표지 요청은 토큰 없이, HTTP/2로 바꾸자는 헤더도 없이 가야 한다. */
    @Test
    void doesNotSendTheTokenToTheWaf() throws Exception {
        List<Headers> received = new CopyOnWriteArrayList<>();
        HttpServer waf = HttpServer.create(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0), 0);
        waf.createContext("/", exchange -> {
            received.add(exchange.getRequestHeaders());
            exchange.sendResponseHeaders(418, -1);
            exchange.close();
        });
        waf.start();
        try {
            contextWithCa("server")
                    .withPropertyValues("defenseloop.execution.coraza.waf-url=http://127.0.0.1:"
                            + waf.getAddress().getPort())
                    .run(context -> {
                        WafAdapter adapter = context.getBean(WafAdapter.class);

                        assertThat(adapter.verify(adapter.read())).isEqualTo(Propagation.ACTIVE);
                        assertThat(received)
                                .singleElement()
                                .satisfies(
                                        headers -> assertThat(headers).doesNotContainKeys("Authorization", "Upgrade"));
                    });
        } finally {
            waf.stop(0);
        }
    }

    /** 파일에서 읽은 토큰에 줄바꿈이 붙거나, 환경 변수가 없는 실수. 시작할 때 막고, 값은 메시지에 넣지 않는다. */
    @ParameterizedTest
    @ValueSource(strings = {"test-token\n", "test-token ${CORAZA_TOKEN}", "${CORAZA_TOKEN}"})
    void refusesAValueThatIsNotAToken(String token) {
        contextWithCa("server")
                .withInitializer(context -> context.getEnvironment()
                        .getPropertySources()
                        .addFirst(new MapPropertySource("token", Map.of("defenseloop.execution.coraza.token", token))))
                .run(context -> {
                    StringWriter trace = new StringWriter();
                    context.getStartupFailure().printStackTrace(new PrintWriter(trace));
                    assertThat(trace.toString())
                            .contains("is not a bearer token")
                            .doesNotContain("test-token");
                });
    }

    @Test
    void thereIsNoAdapterWithoutTheSetting() {
        new ApplicationContextRunner()
                .withConfiguration(AutoConfigurations.of(SslAutoConfiguration.class))
                .withUserConfiguration(CorazaConfiguration.class)
                .run(context -> assertThat(context).hasNotFailed().doesNotHaveBean(WafAdapter.class));
    }

    /** CA는 kubeconfig에 든 모양(PEM을 base64로 감싼 값) 그대로 넣는다. */
    private ApplicationContextRunner contextWithCa(String name) {
        return new ApplicationContextRunner()
                .withConfiguration(AutoConfigurations.of(SslAutoConfiguration.class))
                .withUserConfiguration(CorazaConfiguration.class)
                .withPropertyValues(
                        "spring.ssl.bundle.pem.kubernetes.truststore.certificate=base64:" + certificate(name),
                        "defenseloop.execution.coraza.asset-id=asset-coraza",
                        "defenseloop.execution.coraza.kubernetes-url=https://127.0.0.1:"
                                + server.getAddress().getPort(),
                        "defenseloop.execution.coraza.ssl-bundle=kubernetes",
                        "defenseloop.execution.coraza.token=test-token",
                        "defenseloop.execution.coraza.namespace=lab",
                        "defenseloop.execution.coraza.config-map=coraza-policy",
                        "defenseloop.execution.coraza.waf-url=http://127.0.0.1:1");
    }

    private String certificate(String name) {
        try {
            byte[] der = load(name).getCertificate(name).getEncoded();
            String pem = "-----BEGIN CERTIFICATE-----\n"
                    + Base64.getMimeEncoder().encodeToString(der)
                    + "\n-----END CERTIFICATE-----\n";
            return Base64.getEncoder().encodeToString(pem.getBytes(StandardCharsets.US_ASCII));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private KeyStore load(String name) throws Exception {
        KeyStore store = KeyStore.getInstance("PKCS12");
        try (InputStream file = Files.newInputStream(dir.resolve(name))) {
            store.load(file, PASSWORD);
        }
        return store;
    }

    /** 127.0.0.1용 자체 서명 인증서. JDK에는 인증서를 만드는 공개 API가 없어 keytool을 부른다. */
    private KeyStore selfSigned(String name) throws Exception {
        Path file = dir.resolve(name);
        Process keytool = new ProcessBuilder(
                        Path.of(System.getProperty("java.home"), "bin", "keytool")
                                .toString(),
                        "-genkeypair",
                        "-alias",
                        name,
                        "-keyalg",
                        "EC",
                        "-dname",
                        "CN=" + name,
                        "-ext",
                        "san=ip:127.0.0.1",
                        "-storetype",
                        "PKCS12",
                        "-keystore",
                        file.toString(),
                        "-storepass",
                        new String(PASSWORD))
                .redirectErrorStream(true)
                .start();
        String output = new String(keytool.getInputStream().readAllBytes());
        assertThat(keytool.waitFor(30, TimeUnit.SECONDS)).isTrue();
        assertThat(keytool.exitValue()).as(output).isZero();
        return load(name);
    }
}
