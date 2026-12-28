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

    private static final Pattern SCHEME_AND_HOST = Pattern.compile("^[a-zA-Z][a-zA-Z0-9+.-]*://[^/]*");
    private static final Pattern SCHEME = Pattern.compile("^[a-zA-Z][a-zA-Z0-9+.-]*:[/\\\\]+");
    private static final Pattern SLASHES = Pattern.compile("/{2,}");
    private static final Pattern ENCODED_OPEN = Pattern.compile("%5b", Pattern.CASE_INSENSITIVE);
    private static final Pattern ENCODED_CLOSE = Pattern.compile("%5d", Pattern.CASE_INSENSITIVE);
    private static final Pattern BRACKET = Pattern.compile("\\[([^\\[\\]]*)]");
    private static final Pattern IPV6 = Pattern.compile("[0-9a-fA-F]*:[0-9a-fA-F:.]*");
    /** IPv6 주소의 앞 64비트. 뒤는 한 사람이 마음대로 바꿀 수 있다. */
    private static final int NETWORK_BYTES = 8;

    private final List<Endpoint> endpoints;

    LookupValues(List<Endpoint> endpoints) {
        this.endpoints = endpoints;
    }

    /** @return 목록의 API가 아니거나, 앱에 닿지 않았거나, 조회 값이나 IP가 없으면 빈 값 */
    Optional<Lookup> of(Ungrouped request) {
        if (!request.rules().action().equals("ALLOW")
                || request.path() == null
                || request.query() == null
                || request.clientIp() == null) {
            return Optional.empty();
        }
        // Juice Shop은 이어진 /를 하나로 합친 뒤에 주소를 읽어서, http://rest/user/...의 rest도 경로로 본다.
        List<String> paths = List.of(
                normalized(request.path()),
                normalized(SCHEME.matcher(request.path()).replaceFirst("/")));
        return endpoints.stream()
                .filter(endpoint ->
                        sameMethod(endpoint.method(), request.method()) && paths.contains(normalized(endpoint.path())))
                .findFirst()
                .flatMap(endpoint -> value(request.query(), endpoint.query())
                        .map(value ->
                                new Lookup(request.id(), endpoint.id(), client(request.clientIp()), sha256(value))));
    }

    private static boolean sameMethod(String expected, String method) {
        return expected.equals(method) || expected.equals("GET") && "HEAD".equals(method);
    }

    /** 앱이 같은 경로로 받는 것은 같은 글자가 된다. */
    static String normalized(String path) {
        // Node는 주소에 #이 있으면 역슬래시를 /로 읽는다.
        String withoutHost = SCHEME_AND_HOST.matcher(path).replaceFirst("").replace('\\', '/');
        // 경로에서 +는 공백이 아니라 그 글자다.
        String merged =
                SLASHES.matcher(decoded(withoutHost.replace("+", "%2B"))).replaceAll("/");
        String trimmed =
                merged.length() > 1 && merged.endsWith("/") ? merged.substring(0, merged.length() - 1) : merged;
        return trimmed.toLowerCase(Locale.ROOT);
    }

    /** 이름이 같은 인자가 여럿이면 합쳐서 한 값으로 본다. 따로 세면 요청 하나로 기준을 넘길 수 있다. */
    private static Optional<String> value(String query, String name) {
        List<String> values = Arrays.stream(query.split("&"))
                .map(pair -> pair.split("=", 2))
                .filter(pair -> parameter(pair[0]).equals(name))
                .map(pair -> pair.length == 2 ? decoded(pair[1]) : "")
                .toList();
        return values.isEmpty() ? Optional.empty() : Optional.of(String.join("\0", values));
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
