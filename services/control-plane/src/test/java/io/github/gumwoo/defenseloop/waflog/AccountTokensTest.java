package io.github.gumwoo.defenseloop.waflog;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import tools.jackson.databind.json.JsonMapper;

/** 토큰에서 계정 번호를 읽어 해시로 바꾸는 규칙. docs/design/account-access-incident.md. */
class AccountTokensTest {

    private static final String KEY = "test-account-key-0123456789";

    private final AccountTokens tokens = new AccountTokens(KEY, "data.id");

    @Test
    void sameAccountGivesTheSameHashWhateverElseTheTokenHolds() {
        String hash = tokens.hmacOrNull(CorazaLog.bearer("{\"data\":{\"id\":7},\"iat\":1}"));

        assertThat(hash).matches("[0-9a-f]{64}");
        assertThat(tokens.hmacOrNull(CorazaLog.bearer("{\"iat\":2,\"data\":{\"email\":\"a\",\"id\":7}}")))
                .isEqualTo(hash);
        assertThat(tokens.hmacOrNull(CorazaLog.bearer("{\"data\":{\"id\":\"7\"}}")))
                .isEqualTo(hash);
        assertThat(tokens.hmacOrNull(CorazaLog.bearer("{\"data\":{\"id\":8}}"))).isNotEqualTo(hash);
    }

    /** 번호는 1부터 대입해 볼 수 있다. 키가 다르면 해시도 달라야 한다. */
    @Test
    void hashDependsOnTheKey() {
        String token = CorazaLog.bearer("{\"data\":{\"id\":7}}");
        assertThat(new AccountTokens("another-account-key-012345", "data.id").hmacOrNull(token))
                .isNotEqualTo(tokens.hmacOrNull(token));
    }

    /** Juice Shop이 읽는 모양들이다. 하나라도 읽지 못하면 그 모양으로 피할 수 있다. */
    @ParameterizedTest
    @MethodSource
    void tokenTheAppReadsIsRead(String authorization) {
        assertThat(tokens.hmacOrNull(authorization)).isNotNull();
    }

    static Stream<String> tokenTheAppReadsIsRead() {
        String token = CorazaLog.bearer("{\"data\":{\"id\":77}}").substring("Bearer ".length());
        String[] parts = token.split("\\.");
        return Stream.of(
                "bearer " + token,
                "BEARER " + token,
                "Bearer " + parts[0] + "." + parts[1] + ".", // 서명 없는 토큰
                "Bearer " + parts[0] + "." + parts[1] + "A." + parts[2], // 끝에 남는 글자. Node는 버리고 읽는다
                CorazaLog.bearer("{\"data\":{\"id\":7},\"x\":" + "9".repeat(5_000) + "}"),
                CorazaLog.bearer("{\"data\":{\"id\":7},\"x\":" + "[".repeat(5_000) + "]".repeat(5_000) + "}"),
                CorazaLog.bearer("{" + namesWithTheSameHash(400) + "\"data\":{\"id\":7}}"),
                CorazaLog.bearer("{\"data\":{\"id\":7},\"\\ud800\":1}"), // 짝이 없는 서로게이트
                CorazaLog.bearer("{\"data\":{\"id\":7},\"x\\udc00\":1}"),
                CorazaLog.bearer("{\"data\":{\"id\":[7]}}"),
                CorazaLog.bearer("{\"data\":{\"id\":7},\"x\":\"\uD55C\uAE00\"}"));
    }

    /** ab, bA, "c "는 Jackson의 이름 해시가 같아 어떻게 이어 붙여도 같다. */
    private static String namesWithTheSameHash(int count) {
        StringBuilder names = new StringBuilder();
        for (int i = 0; i < count; i++) {
            String digits = String.format("%6s", Integer.toString(i, 3)).replace(' ', '0');
            names.append('"')
                    .append(digits.replace("0", "ab").replace("1", "bA").replace("2", "c "))
                    .append("\":1,");
        }
        return names.toString();
    }

    /**
     * 실제 Juice Shop이 받아 주소를 돌려준 토큰(experiments/probe-account-tokens). 줄 앞의 번호는 앱이 준 주소의 주인이다. 하나라도 놓치거나, 다른 사람의 주소를
     * 받은 토큰이 같은 값이면 그 모양으로 세기를 피할 수 있다.
     */
    @Test
    void everyTokenTheShopAcceptedIsReadAsItsOwnAccount() throws IOException {
        List<String> answered =
                Files.readAllLines(Path.of("../../experiments/probe-account-tokens/results/answered.txt"));
        assertThat(answered).hasSizeGreaterThan(1_500);

        Map<String, Set<String>> ownersByHash = new HashMap<>();
        for (String line : answered) {
            String[] parts = line.split(" ", 2);
            String hash = tokens.hmacOrNull(JsonMapper.shared().readValue(parts[1], String.class));
            assertThat(hash).as(line).isNotNull();
            ownersByHash.computeIfAbsent(hash, key -> new HashSet<>()).add(parts[0]);
        }
        assertThat(ownersByHash.values())
                .allSatisfy(owners -> assertThat(owners).hasSize(1));
    }

    /** 예외가 나면 로그 수집이 매번 같은 줄에서 멈춘다. */
    @ParameterizedTest
    @MethodSource
    void unreadableTokenIsNotAnError(String authorization) {
        assertThat(tokens.hmacOrNull(authorization)).isNull();
    }

    static Stream<String> unreadableTokenIsNotAnError() {
        return Stream.concat(
                Stream.of(
                        null,
                        "",
                        "Bearer",
                        "Bearer ",
                        "Basic YTpi",
                        "Bearer a.b",
                        "Bearer a.b.c.d",
                        "Bearer ..",
                        "Bearer a..c",
                        "Bearer a.%%%.c",
                        "Bearer a.\u0000.c",
                        "Bearer a." + encode(new byte[] {(byte) 0xff, (byte) 0xfe}) + ".c"),
                List.of(
                                "",
                                "{",
                                "null",
                                "7",
                                "[]",
                                "{}",
                                "{\"data\":null}",
                                "{\"data\":7}",
                                "{\"data\":[7]}",
                                "{\"data\":{}}",
                                "{\"data\":{\"id\":null}}",
                                "{\"id\":7}",
                                "[".repeat(100_000))
                        .stream()
                        .map(CorazaLog::bearer));
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "short", "twenty-three-characters"})
    void refusesAWeakKey(String key) {
        assertThatThrownBy(() -> new AccountTokens(key, "data.id")).hasMessageContaining("at least 24 characters");
    }

    private static String encode(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    @Test
    void readsTheClaimOfTheConfiguredPlace() {
        assertThat(new AccountTokens(KEY, "sub")
                        .hmacOrNull("Bearer h." + encode("{\"sub\":\"7\"}".getBytes(StandardCharsets.UTF_8)) + ".s"))
                .isEqualTo(tokens.hmacOrNull(CorazaLog.bearer("{\"data\":{\"id\":7}}")));
    }
}
