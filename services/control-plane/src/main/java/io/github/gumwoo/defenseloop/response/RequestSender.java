package io.github.gumwoo.defenseloop.response;

import io.github.gumwoo.defenseloop.response.RequestSet.TestRequest;
import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 시험 요청을 세트에 적힌 그대로 보내고 상태 코드를 받는다.
 *
 * <p>소켓에 직접 쓴다. JDK의 HttpClient는 Host 헤더를 바꾸지 못하게 막는데, 주소가 IP면 Host에 IP가 들어가 CRS 규칙 920350이 모든 요청에 걸린다.
 *
 * <p>응답은 상태 코드만 쓰고 나머지는 읽어 버린다. 길이가 적혀 있으면 거기까지만 읽는다. kubectl port-forward는 WAF가 연결을 닫은 것을 약 1초 늦게 전한다. 닫힐 때까지 기다리면
 * 세트를 정한 시간 안에 다 보내지 못한다.
 */
final class RequestSender {

    private static final Pattern STATUS_LINE = Pattern.compile("HTTP/1\\.[01] ([1-5][0-9]{2})(?: .*)?");
    private static final int MAX_LINE = 65_536;

    private RequestSender() {}

    /**
     * @param waf http 주소
     * @param testId 세트의 시험 ID 대신 넣을 값
     * @param timeout 연결부터 응답을 다 받을 때까지의 최대 시간
     * @return 응답 상태 코드
     * @throws IOException 연결하지 못했거나 시간 안에 응답을 다 받지 못함
     */
    static int send(URI waf, TestRequest request, String testId, Duration timeout) throws IOException {
        long deadline = System.nanoTime() + timeout.toNanos();
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(waf.getHost(), waf.getPort()), millisUntil(deadline));
            socket.getOutputStream().write(bytes(request, testId));
            InputStream in = new BufferedInputStream(new UntilDeadline(socket, deadline));
            Matcher statusLine = STATUS_LINE.matcher(readLine(in));
            if (!statusLine.matches()) {
                throw new IOException("not an HTTP/1.x response");
            }
            skipRest(in);
            return Integer.parseInt(statusLine.group(1));
        }
    }

    private static void skipRest(InputStream in) throws IOException {
        long length = -1;
        boolean chunked = false;
        for (String line = readLine(in); !line.isEmpty(); line = readLine(in)) {
            String header = line.toLowerCase(Locale.ROOT);
            if (header.startsWith("content-length:")) {
                length = number(header.substring("content-length:".length()), 10);
            } else if (header.startsWith("transfer-encoding:")) {
                chunked = header.endsWith("chunked");
            }
        }
        if (chunked) {
            for (long size = chunkSize(in); size > 0; size = chunkSize(in)) {
                in.skipNBytes(size);
                readLine(in);
            }
            while (!readLine(in).isEmpty()) {
                // 마지막 조각 뒤에 붙은 헤더
            }
        } else if (length >= 0) {
            in.skipNBytes(length);
        } else {
            in.transferTo(OutputStream.nullOutputStream());
        }
    }

    private static long chunkSize(InputStream in) throws IOException {
        return number(readLine(in).split(";", 2)[0], 16);
    }

    private static long number(String text, int radix) throws IOException {
        try {
            return Long.parseLong(text.strip(), radix);
        } catch (NumberFormatException e) {
            throw new IOException("malformed length in response", e);
        }
    }

    private static String readLine(InputStream in) throws IOException {
        StringBuilder line = new StringBuilder();
        for (int c = in.read(); c != '\n'; c = in.read()) {
            if (c < 0 || line.length() == MAX_LINE) {
                throw new IOException("incomplete response");
            }
            line.append((char) c);
        }
        return line.toString().stripTrailing();
    }

    /** 읽을 때마다 남은 시간만큼만 기다린다. */
    private static final class UntilDeadline extends InputStream {

        private final Socket socket;
        private final long deadline;

        UntilDeadline(Socket socket, long deadline) {
            this.socket = socket;
            this.deadline = deadline;
        }

        @Override
        public int read() throws IOException {
            byte[] one = new byte[1];
            return read(one, 0, 1) < 0 ? -1 : one[0] & 0xff;
        }

        @Override
        public int read(byte[] buffer, int offset, int length) throws IOException {
            socket.setSoTimeout(millisUntil(deadline));
            return socket.getInputStream().read(buffer, offset, length);
        }
    }

    private static byte[] bytes(TestRequest request, String testId) {
        StringBuilder head = new StringBuilder();
        head.append(request.method()).append(' ').append(request.uri()).append(" HTTP/1.1\r\n");
        request.headers()
                .forEach((name, value) -> head.append(name)
                        .append(": ")
                        .append(name.equals(RequestSet.TEST_ID_HEADER) ? testId : value)
                        .append("\r\n"));
        if (request.body() != null) {
            head.append("Content-Length: ").append(request.body().length).append("\r\n");
        }
        head.append("Connection: close\r\n\r\n");
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        bytes.writeBytes(head.toString().getBytes(StandardCharsets.UTF_8));
        if (request.body() != null) {
            bytes.writeBytes(request.body());
        }
        return bytes.toByteArray();
    }

    /** 0은 소켓 옵션에서 무한 대기라는 뜻이라 돌려주지 않는다. */
    private static int millisUntil(long deadline) throws SocketTimeoutException {
        long millis = Duration.ofNanos(deadline - System.nanoTime()).toMillis();
        if (millis <= 0) {
            throw new SocketTimeoutException("no complete response in time");
        }
        return Math.toIntExact(millis);
    }
}
