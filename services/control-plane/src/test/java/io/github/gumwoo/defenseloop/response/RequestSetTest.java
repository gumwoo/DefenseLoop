package io.github.gumwoo.defenseloop.response;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.gumwoo.defenseloop.response.RequestSet.TestRequest;
import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.HexFormat;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.core.io.ClassPathResource;
import org.springframework.core.io.FileSystemResource;
import org.springframework.core.io.Resource;

class RequestSetTest {

    private static final String REQUEST = """
            tests:
              - stages:
                  - input:
                      method: "GET"
                      uri: "/"
                      headers:
                        Host: "a"
                        X-DefenseLoop-Test-Id: "x-0001"
            """;

    @TempDir
    Path dir;

    /** 빌드할 때 넣은 실제 세트. */
    @Test
    void readsTheWholeSet() {
        RequestSet set = load(new ClassPathResource("requests/manifest.json"));

        assertThat(set.requests())
                .hasSize(242)
                .doesNotHaveDuplicates()
                .extracting(TestRequest::id)
                .doesNotHaveDuplicates();
        assertThat(set.requests().stream().filter(TestRequest::attack)).hasSize(48);
        assertThat(set.requests())
                .allSatisfy(request -> {
                    assertThat(URI.create("http://waf" + request.uri())).isNotNull();
                    assertThat(request.headers()).containsEntry("Host", "juice-shop.lab");
                    assertThat(request.headers()).containsEntry(RequestSet.TEST_ID_HEADER, request.id());
                })
                .filteredOn(request -> request.id().equals("attack-0002"))
                .singleElement()
                .satisfies(login -> {
                    assertThat(login.method()).isEqualTo("POST");
                    assertThat(new String(login.body()))
                            .isEqualTo("{\"email\":\"' OR 1=1--\",\"password\":\"Summer2026\"}");
                });
    }

    /** 요청이 빠진 세트로 재검증하면 빠진 만큼 보지 못한 채 통과한다. */
    @Test
    void setThatDoesNotMatchTheManifestDoesNotStart() throws Exception {
        Files.writeString(dir.resolve("a.yaml"), REQUEST);
        String sha256 = HexFormat.of()
                .formatHex(MessageDigest.getInstance("SHA-256").digest(REQUEST.getBytes(StandardCharsets.UTF_8)));

        assertThat(load(manifest(entry("benign", sha256), entry("attack", sha256)))
                        .requests())
                .hasSize(2);
        assertThatThrownBy(() -> load(manifest(entry("benign", sha256), entry("attack", "0".repeat(64)))))
                .hasMessageContaining("not the one in the manifest: a.yaml");
        assertThatThrownBy(() -> load(manifest(entry("benign", sha256))))
                .hasMessageContaining("both benign and attack");
        assertThatThrownBy(() -> load(manifest(entry("other", sha256)))).hasMessageContaining("unknown label");
        assertThatThrownBy(() -> load(manifest())).hasMessageContaining("both benign and attack");
    }

    private Resource manifest(String... sets) throws IOException {
        return new FileSystemResource(
                Files.writeString(dir.resolve("manifest.json"), "{\"sets\": [" + String.join(",", sets) + "]}"));
    }

    private static String entry(String label, String sha256) {
        return "{\"label\": \"%s\", \"file\": \"a.yaml\", \"sha256\": \"%s\"}".formatted(label, sha256);
    }

    private static RequestSet load(Resource manifest) {
        Duration ok = Duration.ofSeconds(1);
        return new RequestSet(new ResponseConfiguration.Properties(ok, ok, ok, ok, ok, ok, 1, Map.of(), manifest));
    }
}
