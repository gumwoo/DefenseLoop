package io.github.gumwoo.defenseloop.execution;

import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;

import io.github.gumwoo.defenseloop.execution.RuleActionChange.Action;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
import java.util.stream.StreamSupport;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.web.client.ResourceAccessException;
import org.springframework.web.client.RestClient;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.images.builder.Transferable;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.utility.MountableFile;
import org.yaml.snakeyaml.Yaml;

/**
 * 로컬 매니페스트와 같은 이미지·명령·환경 변수로 Coraza를 띄워, 바꾼 정책이 실제 요청에 적용되는지 본다. Docker가 떠 있어야 한다.
 *
 * <p>kubelet이 ConfigMap을 Pod의 파일로 옮기는 일만 흉내 낸다(파일 복사). 뒤에 앱이 없어 WAF를 통과한 요청은 502를 받는다.
 */
@Testcontainers
class CorazaAdapterContainerTest {

    private static final Path LOCAL = Path.of("../../deploy/overlays/local");
    private static final int PASSED = 502;
    private static final int BLOCKED = 403;
    private static final String SQLI = "1' OR '1'='1' -- ";
    private static final String XSS = "<script>alert(1)</script>";

    @Container
    private static final GenericContainer<?> CORAZA = coraza();

    @Test
    void changesWhatTheWafBlocks() {
        try (ConfigMapApi api = new ConfigMapApi(CorazaAdapterContainerTest::mountPolicy)) {
            RestClient waf = RestClient.create("http://localhost:" + CORAZA.getMappedPort(8080));
            WafAdapter adapter = new CorazaAdapter("asset-coraza", api.client(), waf, "lab", "coraza-policy");

            PolicySnapshot before = adapter.read();
            assertThat(adapter.verify(before)).isEqualTo(Propagation.ACTIVE);
            assertThat(List.of(search(waf, SQLI), search(waf, XSS))).containsExactly(PASSED, PASSED);

            PolicySnapshot blocking = applied(adapter.apply(before, change("942100")));
            awaitActive(adapter, blocking);
            assertThat(List.of(search(waf, SQLI), search(waf, XSS))).containsExactly(BLOCKED, PASSED);

            // 번호는 맞는 모양인데 이 CRS에 없는 규칙. Coraza가 새 정책을 거절하고 앞의 정책으로 계속 검사한다.
            PolicySnapshot rejected = applied(adapter.apply(blocking, change("942999")));
            await().atMost(Duration.ofSeconds(30)).until(() -> CORAZA.getLogs().contains("previous policy stays"));
            assertThat(adapter.verify(rejected)).isEqualTo(Propagation.PENDING);
            assertThat(search(waf, SQLI)).isEqualTo(BLOCKED);

            PolicySnapshot restored = applied(adapter.rollback(rejected, before));
            awaitActive(adapter, restored);
            assertThat(search(waf, SQLI)).isEqualTo(PASSED);
        }
    }

    /** 관측 상태의 WAF가 큰 요청 하나로 죽거나 점수로 막지 않게 하는 매니페스트 값. 근거는 experiments/probe-coraza-large-request에 있다. */
    @Test
    void manifestKeepsLargeRequestsFromStoppingTheWaf() {
        RestClient waf = RestClient.create("http://localhost:" + CORAZA.getMappedPort(8080));
        String manyAttacks = IntStream.range(0, 900)
                .mapToObj(i -> "a" + i + "=" + URLEncoder.encode(SQLI + XSS, StandardCharsets.UTF_8))
                .collect(Collectors.joining("&"));

        assertThat(post(waf, manyAttacks)).as("점수 차단 기준").isEqualTo(PASSED);
        assertThat(post(waf, "q=" + "a".repeat(131072 - 3))).as("본문 한도 바로 아래").isEqualTo(PASSED);
        assertThat(post(waf, "q=" + "a".repeat(131072 - 2))).as("본문 한도").isEqualTo(413);
        // H가 없으면 파서가 규칙 ID를 읽지 못하고, K가 있으면 기록이 걸린 값 수의 제곱으로 커진다.
        assertThat(CORAZA.getEnvMap().get("CORAZA_AUDIT_LOG_PARTS"))
                .contains("H")
                .doesNotContain("K");
    }

    /** 제어 규칙(pass)을 차단으로 바꾸면 정상 요청까지 막힌다. 바꿀 수 있다고 한 번호와 이미지의 탐지 규칙(block)이 같은지 본다. */
    @Test
    void onlyDetectionRulesCanChange() throws Exception {
        String rules = CORAZA.execInContainer("sh", "-c", "cat /opt/coraza/owasp-crs/rules/*.conf")
                .getStdout()
                .replaceAll("(?m)^\\s*#.*$", "");
        Set<String> detection = new TreeSet<>();
        Set<String> control = new TreeSet<>();
        for (String rule : rules.split("(?m)^(?=Sec(Rule|Action)\\b)")) {
            List<String> ids = Pattern.compile("\\bid:(\\d+)")
                    .matcher(rule)
                    .results()
                    .map(id -> id.group(1))
                    .toList();
            boolean blocks = Pattern.compile("(?m)^\\s*block,").matcher(rule).find();
            (blocks ? detection : control).addAll(ids);
        }

        assertThat(detection).contains("942100", "941100", "930100");
        assertThat(control).contains("942011", "920539").noneMatch(id -> CorazaPolicy.canChange(Set.of(id)));
        assertThat(detection)
                .filteredOn(id -> id.compareTo("911000") >= 0 && id.compareTo("945000") < 0)
                .allMatch(id -> CorazaPolicy.canChange(Set.of(id)));
    }

    private static GenericContainer<?> coraza() {
        Map<?, ?> spec = (Map<?, ?>) ((List<?>) podSpec().get("containers")).getFirst();
        String[] args =
                ((List<?>) spec.get("args")).stream().map(String::valueOf).toArray(String[]::new);
        GenericContainer<?> container = new GenericContainer<>((String) spec.get("image"))
                .withCommand(args)
                .withCopyFileToContainer(
                        MountableFile.forHostPath(LOCAL.resolve("coraza-run.sh")),
                        mountPath("coraza-run") + "/coraza-run.sh")
                .withExposedPorts(8080)
                .waitingFor(Wait.forHttp("/").forStatusCode(PASSED));
        for (Object env : (List<?>) spec.get("env")) {
            Map<?, ?> variable = (Map<?, ?>) env;
            container.withEnv((String) variable.get("name"), (String) variable.get("value"));
        }
        return container.withEnv("BACKEND", "127.0.0.1:9");
    }

    /** 매니페스트가 이 ConfigMap을 마운트한 폴더. 스크립트가 보는 경로와 다르면 정책이 반영되지 않아 테스트가 실패한다. */
    private static String mountPath(String configMap) {
        Object volume = ((List<?>) podSpec().get("volumes"))
                .stream()
                        .map(v -> (Map<?, ?>) v)
                        .filter(v ->
                                v.get("configMap") instanceof Map<?, ?> source && configMap.equals(source.get("name")))
                        .findFirst()
                        .orElseThrow()
                        .get("name");
        Map<?, ?> container = (Map<?, ?>) ((List<?>) podSpec().get("containers")).getFirst();
        return ((List<?>) container.get("volumeMounts"))
                .stream()
                        .map(mount -> (Map<?, ?>) mount)
                        .filter(mount -> volume.equals(mount.get("name")))
                        .map(mount -> (String) mount.get("mountPath"))
                        .findFirst()
                        .orElseThrow();
    }

    private static Map<?, ?> podSpec() {
        try {
            String manifest = Files.readString(LOCAL.resolve("coraza.yaml"));
            Map<?, ?> deployment = StreamSupport.stream(
                            new Yaml().loadAll(manifest).spliterator(), false)
                    .map(document -> (Map<?, ?>) document)
                    .filter(document -> "Deployment".equals(document.get("kind")))
                    .findFirst()
                    .orElseThrow();
            Map<?, ?> template = (Map<?, ?>) ((Map<?, ?>) deployment.get("spec")).get("template");
            return (Map<?, ?>) template.get("spec");
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private static void mountPolicy(Map<String, String> files) {
        String file = files.getOrDefault(CorazaAdapter.FILE, "");
        CORAZA.copyFileToContainer(Transferable.of(file), mountPath("coraza-policy") + "/" + CorazaAdapter.FILE);
    }

    private static RuleActionChange change(String ruleId) {
        return new RuleActionChange(Action.BLOCK, Set.of(ruleId));
    }

    private static PolicySnapshot applied(ChangeResult result) {
        assertThat(result).isInstanceOf(ChangeResult.Applied.class);
        return ((ChangeResult.Applied) result).current();
    }

    /** 재로드하는 순간의 요청은 드물게 응답 없이 끊긴다. 반영되지 않은 것으로 보고 다시 확인한다. */
    private static void awaitActive(WafAdapter adapter, PolicySnapshot policy) {
        await().atMost(Duration.ofSeconds(30))
                .ignoreException(ResourceAccessException.class)
                .until(() -> adapter.verify(policy) == Propagation.ACTIVE);
    }

    private static int post(RestClient waf, String form) {
        return waf.post()
                .uri("/rest/products/search")
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .body(form.getBytes(StandardCharsets.UTF_8))
                .exchange((request, response) -> response.getStatusCode().value());
    }

    private static int search(RestClient waf, String query) {
        return waf.get()
                .uri("/rest/products/search?q={query}", query)
                .exchange((request, response) -> response.getStatusCode().value());
    }
}
