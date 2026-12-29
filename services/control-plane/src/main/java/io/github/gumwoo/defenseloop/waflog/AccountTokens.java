package io.github.gumwoo.defenseloop.waflog;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Base64;
import java.util.HexFormat;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.util.Assert;
import tools.jackson.core.JacksonException;
import tools.jackson.core.StreamReadConstraints;
import tools.jackson.core.TokenStreamFactory;
import tools.jackson.core.json.JsonFactory;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * 요청의 토큰(JWT)에 적힌 계정 번호를 비밀 키를 넣은 해시로 바꾼다. 토큰과 계정 번호는 저장하지 않는다(docs/design/account-access-incident.md).
 *
 * <p>서명은 검증하지 않는다. 누구나 아무 번호나 적을 수 있으므로, 이 계정이 실제로 쓰였다는 뜻이 아니다.
 *
 * <p>WAF 로그를 읽는 설정({@link CorazaPodLogsConfiguration}, {@link AwsWafLogsConfiguration})이 켠다. 로그 수집기와 WAF 실행기가 같은 로그를 함께
 * 저장하므로 두 역할의 키가 같아야 한다. 다르면 한 계정이 둘로 세어진다.
 */
@ConfigurationProperties("defenseloop.waflog.account")
final class AccountTokens {

    private static final int MIN_KEY_LENGTH = 24;
    private static final String HMAC = "HmacSHA256";
    private static final Pattern BEARER = Pattern.compile("Bearer +(\\S+)", Pattern.CASE_INSENSITIVE);

    /** 짝이 없는 서로게이트({@code \\ud800})가 이름에 있으면 Jackson은 거절하고 Node는 읽는다. 읽을 수 있는 글자로 바꾼 뒤 읽는다. */
    private static final Pattern SURROGATE = Pattern.compile("\\\\u[dD][89a-fA-F][0-9a-fA-F]{2}");

    /**
     * 한도를 두지 않는다. 기본 한도면 아주 긴 숫자나 깊은 배열, 해시가 같은 이름 수백 개를 끼워 넣어, 앱은 읽고 우리는 읽지 못하는 토큰을 만들 수 있다. 토큰의 길이는
     * 헤더 크기가 막는다.
     */
    private static final JsonMapper JSON = JsonMapper.builder(JsonFactory.builder()
                    .streamReadConstraints(StreamReadConstraints.builder()
                            .maxNumberLength(Integer.MAX_VALUE)
                            .maxNestingDepth(Integer.MAX_VALUE)
                            .maxNameLength(Integer.MAX_VALUE)
                            .build())
                    .disable(TokenStreamFactory.Feature.CANONICALIZE_PROPERTY_NAMES) // 해시가 같은 이름의 수를 제한한다
                    .build())
            .build();

    private final SecretKeySpec key;
    private final String[] claim;

    /**
     * @param key 해시에 넣는 비밀 키
     * @param claim 토큰에서 계정 번호가 있는 자리. 안쪽은 점으로 잇는다(예: data.id)
     */
    AccountTokens(String key, String claim) {
        Assert.isTrue(
                key != null && key.length() >= MIN_KEY_LENGTH,
                "defenseloop.waflog.account.key is required and must be at least " + MIN_KEY_LENGTH + " characters");
        Assert.isTrue(
                claim != null && claim.matches("[^\\s.]+(\\.[^\\s.]+)*"),
                "defenseloop.waflog.account.claim is required, like data.id");
        this.key = new SecretKeySpec(key.getBytes(StandardCharsets.UTF_8), HMAC);
        this.claim = claim.split("\\.");
    }

    /**
     * 토큰은 보낸 쪽이 쓴 값이라 어떤 글자가 와도 예외를 던지지 않는다. 던지면 로그 수집이 매번 같은 줄에서 멈춘다.
     *
     * @param authorization Authorization 헤더 값
     * @return 계정 번호를 읽지 못했으면 null
     */
    String hmacOrNull(String authorization) {
        if (authorization == null) {
            return null;
        }
        Matcher bearer = BEARER.matcher(authorization.strip());
        if (!bearer.matches()) {
            return null;
        }
        String[] parts = bearer.group(1).split("\\.", -1);
        String account = parts.length == 3 ? accountOrNull(parts[1]) : null;
        return account == null ? null : hmac(account);
    }

    private String accountOrNull(String part) {
        String payload;
        JsonNode node;
        try {
            // 글자 하나가 남으면 바이트가 되지 않는다. Node는 버리고 읽지만 Java는 예외를 던진다.
            String whole = part.length() % 4 == 1 ? part.substring(0, part.length() - 1) : part;
            payload = new String(Base64.getUrlDecoder().decode(whole), StandardCharsets.UTF_8);
            node = JSON.readTree(SURROGATE.matcher(payload).replaceAll("\\\\ufffd"));
        } catch (IllegalArgumentException | JacksonException e) {
            return null;
        }
        for (String name : claim) {
            node = node == null ? null : node.get(name);
        }
        if (node == null || node.isNull()) {
            return null;
        }
        // 번호 하나가 아니라 목록이나 객체면 내용 전체를 한 값으로 본다.
        return node.isContainer() ? payload : node.asString();
    }

    private String hmac(String account) {
        try {
            Mac mac = Mac.getInstance(HMAC);
            mac.init(key);
            return HexFormat.of().formatHex(mac.doFinal(account.getBytes(StandardCharsets.UTF_8)));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(HMAC + " is required by the Java platform", e);
        }
    }
}
