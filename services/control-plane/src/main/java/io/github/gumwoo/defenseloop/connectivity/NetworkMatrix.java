package io.github.gumwoo.defenseloop.connectivity;

import java.io.InputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.springframework.util.Assert;
import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.json.JsonMapper;

/**
 * 네임스페이스 하나에서 허용하는 통신과 막아야 하는 통신({@code policies/network-matrix.yaml}).
 *
 * @param connections 이름 순서다
 * @param sha256 내용의 해시. 주석이나 적은 순서만 바뀌면 그대로다
 */
record NetworkMatrix(List<Connection> connections, String sha256) {

    /** @param allowed 열려 있어야 하면 true, 막혀 있어야 하면 false */
    record Connection(String name, String source, String destination, int port, boolean allowed) {}

    /** 파일의 시험 하나. netassert v2의 키 가운데 쓰는 것만 있다. netassert는 모르는 키를 무시하지만 여기서는 거절한다. */
    private record Entry(
            String name, String type, String protocol, Integer targetPort, Integer exitCode, Source src, Target dst) {

        private record Source(Resource k8sResource) {}

        private record Resource(String kind, String name, String namespace) {}

        private record Target(Host host) {}

        private record Host(String name) {}

        Connection connection() {
            Assert.notNull(name, "a check has no name");
            Assert.isTrue("k8s".equals(type) && "tcp".equals(protocol), () -> name + " must be a k8s tcp check");
            Assert.isTrue(
                    src != null
                            && src.k8sResource() != null
                            && "deployment".equals(src.k8sResource().kind()),
                    () -> name + " must start from a deployment");
            Assert.isTrue(dst != null && dst.host() != null, () -> name + " has no destination");
            Assert.isTrue(
                    targetPort != null && targetPort > 0 && targetPort <= 65535, () -> name + " has no valid port");
            Assert.isTrue(
                    exitCode != null && (exitCode == 0 || exitCode == 1), () -> name + " must have exitCode 0 or 1");
            String source = src.k8sResource().name();
            String destination = dst.host().name();
            for (String text : new String[] {name, source, destination}) {
                Assert.isTrue(text != null && NAME.matcher(text).matches(), () -> name + " has an invalid name");
            }
            return new Connection(name, source, destination, targetPort, exitCode == 0);
        }
    }

    /** 근거 ID와 주소에 그대로 쓴다. */
    private static final Pattern NAME = Pattern.compile("[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?");

    private static final JsonMapper JSON = JsonMapper.builder()
            .enable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
            .build();

    /** 빠뜨린 통신이 있으면 예외를 던진다. 시험하지 않는 통신이 조용히 생기지 않게 한다. */
    static NetworkMatrix read(InputStream yaml) {
        LoaderOptions options = new LoaderOptions();
        options.setAllowDuplicateKeys(false);
        List<Entry> entries = JSON.convertValue(
                new Yaml(new SafeConstructor(options)).load(yaml), new TypeReference<List<Entry>>() {});
        Assert.notEmpty(entries, "network matrix is empty");
        List<Connection> connections = entries.stream()
                .map(Entry::connection)
                .sorted(Comparator.comparing(Connection::name))
                .toList();
        // 프로브는 서비스 이름으로만 고른다. 다른 네임스페이스를 적어도 같은 프로브로 시험하게 된다.
        Assert.isTrue(
                entries.stream()
                                .map(entry -> entry.src().k8sResource().namespace())
                                .distinct()
                                .count()
                        == 1,
                "network matrix must stay in one namespace");
        requireComplete(connections);
        return new NetworkMatrix(connections, sha256(JSON.writeValueAsBytes(connections)));
    }

    /** 출발지나 목적지로 나온 서비스 모두. */
    Set<String> services() {
        return services(connections);
    }

    private static Set<String> services(List<Connection> connections) {
        return connections.stream()
                .flatMap(it -> Stream.of(it.source(), it.destination()))
                .collect(Collectors.toCollection(TreeSet::new));
    }

    private static void requireComplete(List<Connection> connections) {
        Assert.isTrue(
                connections.stream().map(Connection::name).distinct().count() == connections.size(),
                "network matrix has two checks with the same name");
        Map<String, List<Connection>> byDestination =
                connections.stream().collect(Collectors.groupingBy(Connection::destination));
        byDestination.forEach((destination, checks) -> {
            Set<String> others = services(connections);
            others.remove(destination);
            Assert.isTrue(
                    checks.stream().map(Connection::source).sorted().toList().equals(List.copyOf(others)),
                    () -> "network matrix must have exactly one check to " + destination + " from each of " + others);
            // 들어오는 정책 하나에 포트 하나만 다룬다.
            Assert.isTrue(
                    checks.stream().map(Connection::port).distinct().count() == 1,
                    () -> "checks to " + destination + " have different ports");
        });
    }

    private static String sha256(byte[] bytes) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(bytes);
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is required by the Java platform", e);
        }
    }
}
