package io.github.gumwoo.defenseloop.connectivity;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.gumwoo.defenseloop.connectivity.NetworkMatrix.Connection;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class NetworkMatrixTest {

    @Test
    void shippedMatrixIsWhatTheDesignSays() {
        assertThat(shipped().connections())
                .containsExactly(
                        new Connection("ledger-to-orders", "ledger", "orders", 8080, false),
                        new Connection("orders-to-ledger", "orders", "ledger", 5432, true),
                        new Connection("web-to-ledger", "web", "ledger", 5432, false),
                        new Connection("web-to-orders", "web", "orders", 8080, true));
        assertThat(shipped().services()).containsExactly("ledger", "orders", "web");
    }

    /** 해시가 다르면 전후를 견주지 않는다. 뜻이 같은데 달라지면 안 되고, 뜻이 다른데 같으면 안 된다. */
    @Test
    void hashFollowsTheMeaningAndNotTheText() {
        String matrix = check("a-to-b", "a", "b", 80, 0) + check("b-to-a", "b", "a", 81, 1);
        String hash = read(matrix).sha256();

        assertThat(hash).matches("[0-9a-f]{64}");
        assertThat(read("# 주석\n" + check("b-to-a", "b", "a", 81, 1) + check("a-to-b", "a", "b", 80, 0))
                        .sha256())
                .isEqualTo(hash);
        assertThat(read(check("a-to-b", "a", "b", 80, 1) + check("b-to-a", "b", "a", 81, 1))
                        .sha256())
                .isNotEqualTo(hash);
        assertThat(read(check("a-to-b", "a", "b", 82, 0) + check("b-to-a", "b", "a", 81, 1))
                        .sha256())
                .isNotEqualTo(hash);
    }

    /** 시험하지 않는 통신이 조용히 생기지 않게 한다. */
    @Test
    void everyOtherServiceIsCheckedAgainstEachDestination() {
        String complete = check("a-to-b", "a", "b", 80, 0) + check("c-to-b", "c", "b", 80, 1);
        assertThat(read(complete).connections()).hasSize(2);

        refuses(complete + check("a-to-c", "a", "c", 81, 0), "exactly one check to c from each of [a, b]");
        refuses(complete + check("again", "a", "b", 80, 1), "exactly one check to b from each of [a, c]");
        refuses(complete + check("b-to-b", "b", "b", 80, 1), "exactly one check to b from each of [a, c]");
        refuses(complete + check("a-to-b", "d", "b", 80, 1), "same name");
        refuses(check("a-to-b", "a", "b", 80, 0) + check("c-to-b", "c", "b", 81, 1), "different ports");
        refuses(complete.replaceFirst("namespace: test", "namespace: other"), "one namespace");
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', textBlock = """
            exitCode: 0 | exitCode: 2 | must have exitCode 0 or 1
            exitCode: 0 | attempts: 3 | attempts
            targetPort: 80 | targetPort: 0 | no valid port
            targetPort: 80 | targetPort: 65536 | no valid port
            type: k8s | type: vm | must be a k8s tcp check
            protocol: tcp | protocol: udp | must be a k8s tcp check
            kind: deployment | kind: pod | must start from a deployment
            name: a, | name: A_1, | invalid name
            name: b } | name: 10.0.0.1 } | invalid name
            name: a-to-b | name: a/b | invalid name
            name: a-to-b | nam: a-to-b | nam
            protocol: tcp | type: k8s | duplicate key
            """)
    void refusesAnythingItDoesNotKnow(String from, String to, String message) {
        String valid = check("a-to-b", "a", "b", 80, 0);
        assertThat(read(valid).connections()).hasSize(1);
        assertThat(valid).contains(from);

        refuses(valid.replace(from, to), message);
    }

    @ParameterizedTest
    @CsvSource({"''", "'[]'", "'a: 1'", "text"})
    void refusesAnEmptyOrOtherDocument(String yaml) {
        assertThatThrownBy(() -> read(yaml)).isInstanceOf(RuntimeException.class);
    }

    static NetworkMatrix shipped() {
        try (InputStream in = NetworkMatrixTest.class.getResourceAsStream("/policies/network-matrix.yaml")) {
            return NetworkMatrix.read(in);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    static NetworkMatrix read(String yaml) {
        return NetworkMatrix.read(new ByteArrayInputStream(yaml.getBytes(StandardCharsets.UTF_8)));
    }

    static String check(String name, String source, String destination, int port, int exitCode) {
        return """
                - name: %s
                  type: k8s
                  protocol: tcp
                  targetPort: %d
                  exitCode: %d
                  src: { k8sResource: { kind: deployment, name: %s, namespace: test } }
                  dst: { host: { name: %s } }
                """.formatted(name, port, exitCode, source, destination);
    }

    private static void refuses(String yaml, String message) {
        assertThatThrownBy(() -> read(yaml)).hasMessageContaining(message);
    }
}
