package io.github.gumwoo.defenseloop.detection;

import io.github.gumwoo.defenseloop.detection.LookupProperties.Endpoint;
import io.github.gumwoo.defenseloop.waflog.IncidentRequests.Ungrouped;
import io.github.gumwoo.defenseloop.waflog.LookupRequests.Lookup;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.URLDecoder;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 요청에서 조회한 값을 뽑는다.
 *
 * <p>같은 조회를 다르게 쓴 요청(대소문자, 겹친 {@code /}, 인코딩, 배열, {@code HEAD}, 주소를 통째로 쓴 것)을 같은 것으로 본다. 요청은 보낸 쪽이 쓴 값이라 어떤 글자가
 * 와도 예외를 던지지 않는다. 던지면 묶기가 매번 같은 요청에서 멈춘다.
 */
class LookupValues {

    private static final Pattern SLASHES = Pattern.compile("/{2,}");
    private static final Pattern ENCODED_OPEN = Pattern.compile("%5b", Pattern.CASE_INSENSITIVE);
    private static final Pattern ENCODED_CLOSE = Pattern.compile("%5d", Pattern.CASE_INSENSITIVE);
    private static final Pattern BRACKET = Pattern.compile("\\[([^\\[\\]]*)]");
    private static final Pattern IPV6 = Pattern.compile("[0-9a-fA-F]*:[0-9a-fA-F:.]*");
    /** IPv6 주소의 앞 64비트. 뒤는 한 사람이 마음대로 바꿀 수 있다. */
    private static final int NETWORK_BYTES = 8;

    private final List<Endpoint> endpoints;

    LookupValues(List<Endpoint> endpoints) {
        // samePath가 끝만 비교할 때가 있어 긴 경로부터 본다.
        this.endpoints = endpoints.stream()
                .sorted(Comparator.comparingInt(
                        endpoint -> -normalized(endpoint.path()).length()))
                .toList();
    }

    /** @return 목록의 API가 아니거나, 앱에 닿지 않았거나, 조회 값(계정)이나 IP가 없으면 빈 값 */
    Optional<Lookup> of(Ungrouped request) {
        if (!request.rules().action().equals("ALLOW") || request.path() == null || request.clientIp() == null) {
            return Optional.empty();
        }
        return endpoints.stream()
                .filter(endpoint -> sameMethod(endpoint.method(), request.method())
                        && samePath(normalized(endpoint.path()), request.path()))
                .flatMap(endpoint -> valueSha256(endpoint, request)
                        .map(value -> new Lookup(request.id(), endpoint.id(), client(request.clientIp()), value))
                        .stream())
                .findFirst();
    }

    private static Optional<String> valueSha256(Endpoint endpoint, Ungrouped request) {
        if (endpoint.account()) {
            return refused(request.responseStatus()) ? Optional.empty() : Optional.ofNullable(request.accountHmac());
        }
        return request.query() == null
                ? Optional.empty()
                : value(request.query(), endpoint.query()).map(LookupValues::sha256);
    }

    /** 앱이 거절한 토큰은 아무 번호나 적은 것일 수 있어 세지 않는다. 응답 코드를 모르면(AWS WAF) 거절했다고 보지 않는다. */
    private static boolean refused(Integer status) {
        return status != null && status >= 300 && status != 304;
    }

    private static boolean sameMethod(String expected, String method) {
        return expected.equals(method) || expected.equals("GET") && "HEAD".equals(method);
    }

    /**
     * 주소를 통째로 쓰거나 역슬래시를 섞으면 어디까지를 호스트로 읽는지가 앱마다 다르다. Juice Shop은 {@code http://rest/user}의 {@code rest}는 경로로,
     * {@code http:///\x/rest}의 {@code x}는 호스트로 읽는다. 맞히지 않고 끝이 같으면 같은 경로로 본다.
     */
    private static boolean samePath(String expected, String path) {
        boolean hostUnclear = !path.startsWith("/") || path.indexOf('\\') >= 0;
        return hostUnclear
                ? normalized(path).endsWith(expected)
                : normalized(path).equals(expected);
    }

    /** 앱이 같은 경로로 받는 것은 같은 글자가 된다. 끝의 /는 없앤다. */
    static String normalized(String path) {
        // 경로에서 +는 공백이 아니라 그 글자다.
        String merged = SLASHES.matcher(decoded(path.replace('\\', '/').replace("+", "%2B")))
                .replaceAll("/");
        String trimmed = merged.endsWith("/") ? merged.substring(0, merged.length() - 1) : merged;
        return trimmed.toLowerCase(Locale.ROOT);
    }

    /**
     * 이름이 같은 인자가 여럿이면 합쳐서 한 값으로 본다. 따로 세면 요청 하나로 기준을 넘길 수 있다.
     *
     * <p>여럿이면 디코딩하지 않고 이름까지 받은 글자 그대로 합친다. 앱은 그 가운데 일부만 이 이름으로 읽을 수 있어({@code %65mail[]%ff}), 값만 합치면 진짜 이름의
     * 자리를 옮기며 다른 사람을 조회해도 같은 값이 된다.
     */
    private static Optional<String> value(String query, String name) {
        List<String> pairs = Arrays.stream(query.split("&"))
                .filter(pair -> parameter(pair.split("=", 2)[0]).equals(name))
                .toList();
        if (pairs.size() != 1) {
            return pairs.isEmpty() ? Optional.empty() : Optional.of(String.join("&", pairs));
        }
        String[] only = pairs.getFirst().split("=", 2);
        return Optional.of(only.length == 2 ? decoded(only[1]) : "");
    }

    /**
     * {@code email[]}, {@code email[0]}, {@code [email]}도 {@code email}이다. Express가 쓰는 qs가 이렇게 읽는다.
     *
     * <p>qs처럼 대괄호를 먼저 푼다. 나머지를 디코딩할 수 없어도({@code email%5B%5D%ff}) 대괄호는 풀린다.
     */
    private static String parameter(String text) {
        String brackets = ENCODED_CLOSE
                .matcher(ENCODED_OPEN.matcher(text).replaceAll("["))
                .replaceAll("]");
        String name = decodedLoosely(brackets).orElse(brackets);
        Matcher bracket = BRACKET.matcher(name);
        if (!bracket.find()) {
            return name;
        }
        return bracket.start() > 0 ? name.substring(0, bracket.start()) : bracket.group(1);
    }

    /** @return 디코딩할 수 없으면 받은 글자 그대로 */
    private static String decoded(String text) {
        // UTF-8이 아닌 바이트는 모두 같은 글자가 되어 서로 다른 값을 가리지 못한다.
        return decodedLoosely(text)
                .filter(decoded -> decoded.indexOf('\uFFFD') < 0)
                .orElse(text);
    }

    /** @return UTF-8이 아닌 바이트는 U+FFFD로 바꾼다. %의 뒤가 16진수가 아니면 빈 값 */
    private static Optional<String> decodedLoosely(String text) {
        try {
            return Optional.of(URLDecoder.decode(text, StandardCharsets.UTF_8));
        } catch (IllegalArgumentException e) {
            return Optional.empty();
        }
    }

    /** @return IPv6면 /64 네트워크, 아니면 받은 그대로 */
    private static String client(String ip) {
        // 주소 모양이 아닌 글자를 주면 InetAddress가 DNS에 묻는다.
        if (!IPV6.matcher(ip).matches()) {
            return ip;
        }
        try {
            // IPv4를 담은 주소(::ffff:192.0.2.1)는 IPv4로 읽힌다.
            InetAddress address = InetAddress.getByName(ip);
            if (!(address instanceof Inet6Address)) {
                return address.getHostAddress();
            }
            byte[] network = Arrays.copyOf(Arrays.copyOf(address.getAddress(), NETWORK_BYTES), 16);
            return InetAddress.getByAddress(network).getHostAddress() + "/64";
        } catch (UnknownHostException e) {
            return ip;
        }
    }

    private static String sha256(String value) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
