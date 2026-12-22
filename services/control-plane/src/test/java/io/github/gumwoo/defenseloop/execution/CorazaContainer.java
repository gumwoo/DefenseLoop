package io.github.gumwoo.defenseloop.execution;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.stream.StreamSupport;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.images.builder.Transferable;
import org.testcontainers.utility.MountableFile;
import org.yaml.snakeyaml.Yaml;

/** 로컬 매니페스트(deploy/overlays/local/coraza.yaml)와 같은 이미지·명령·환경 변수로 띄우는 Coraza. */
public final class CorazaContainer {

    private static final Path LOCAL = Path.of("../../deploy/overlays/local");

    private CorazaContainer() {}

    public static URI url(GenericContainer<?> coraza) {
        return URI.create("http://localhost:" + coraza.getMappedPort(8080));
    }

    /** 뒤에 앱이 없어 WAF를 통과한 요청은 502를 받는다. */
    public static GenericContainer<?> create() {
        Map<?, ?> spec = (Map<?, ?>) ((List<?>) podSpec().get("containers")).getFirst();
        String[] args =
                ((List<?>) spec.get("args")).stream().map(String::valueOf).toArray(String[]::new);
        GenericContainer<?> container = new GenericContainer<>((String) spec.get("image"))
                .withCommand(args)
                .withCopyFileToContainer(
                        MountableFile.forHostPath(LOCAL.resolve("coraza-run.sh")),
                        mountPath("coraza-run") + "/coraza-run.sh")
                .withExposedPorts(8080)
                .waitingFor(Wait.forHttp("/").forStatusCode(502));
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

    /** kubelet이 ConfigMap을 Pod의 파일로 옮기는 일을 대신한다. */
    public static void mountPolicy(GenericContainer<?> coraza, Map<String, String> files) {
        String file = files.getOrDefault(CorazaAdapter.FILE, "");
        coraza.copyFileToContainer(Transferable.of(file), mountPath("coraza-policy") + "/" + CorazaAdapter.FILE);
    }
}
