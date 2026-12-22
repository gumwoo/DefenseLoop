package io.github.gumwoo.defenseloop.response;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.gumwoo.defenseloop.response.RequestSet.TestRequest;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class RequestSenderTest {

    private static final Duration TIMEOUT = Duration.ofSeconds(5);

    private ServerSocket server;

    @BeforeEach
    void listen() throws IOException {
        server = new ServerSocket(0, 1, InetAddress.getLoopbackAddress());
    }

    @AfterEach
    void close() throws IOException {
        server.close();
    }

    /** 경로를 정리하거나 다시 인코딩하면 경로 조작 공격이 다른 요청이 된다. */
    @Test
    void sendsTheRequestAsWritten() throws Exception {
        String body = "{\"message\":\"한글 ' OR 1=1--\"}";
        CompletableFuture<String> received = answer("HTTP/1.1 201 Created\r\nContent-Length: 2\r\n\r\nok");

        int status = send(request("PUT", "/ftp/../%2e%2e/a?q=%27%20[x]", body), TIMEOUT);

        assertThat(status).isEqualTo(201);
        assertThat(received.get())
                .isEqualTo("PUT /ftp/../%2e%2e/a?q=%27%20[x] HTTP/1.1\r\n"
                        + "Host: juice-shop.lab\r\n"
                        + "X-DefenseLoop-Test-Id: run-attack-0001\r\n"
                        + "Content-Length: " + body.getBytes(StandardCharsets.UTF_8).length + "\r\n"
                        + "Connection: close\r\n\r\n"
                        + body);
    }

    @Test
    void sendsNoLengthWithoutABody() throws Exception {
        CompletableFuture<String> received = answer("HTTP/1.1 403 Forbidden\r\n\r\n");

        assertThat(send(request("GET", "/", null), TIMEOUT)).isEqualTo(403);
        assertThat(received.get()).doesNotContain("Content-Length").endsWith("Connection: close\r\n\r\n");
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "",
                "HTTP/1.1 20",
                "HTTP/1.1 200 OK\r\n",
                "SSH-2.0-OpenSSH\r\n",
                "HTTP/2 200\r\n\r\n",
                "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nok",
                "HTTP/1.1 200 OK\r\nContent-Length: x\r\n\r\nok",
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n"
            })
    void somethingElseThanAResponseIsAFailure(String answer) {
        answer(answer);

        assertThatThrownBy(() -> send(request("GET", "/", null), TIMEOUT)).isInstanceOf(IOException.class);
    }

    /** kubectl port-forward는 연결이 닫힌 것을 늦게 전한다. 다 받은 응답이면 닫히기를 기다리지 않는다. */
    @ParameterizedTest
    @ValueSource(
            strings = {
                "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
                "HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n",
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n1a;x=1\r\nabcdefghijklmnopqrstuvwxyz\r\n0\r\n\r\n"
            })
    void wholeResponseIsEnoughWhenTheConnectionStaysOpen(String answer) throws Exception {
        CompletableFuture<Void> closed = new CompletableFuture<>();
        CompletableFuture<Void> server = CompletableFuture.runAsync(() -> {
            try (Socket socket = this.server.accept()) {
                socket.getOutputStream().write(answer.getBytes(StandardCharsets.US_ASCII));
                closed.join();
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
        });

        assertThat(send(request("GET", "/", null), Duration.ofSeconds(1))).isEqualTo(200);

        closed.complete(null);
        server.join();
    }

    /** 응답을 조금씩 끝없이 보내도 정한 시간에 끝나야 한다. */
    @Test
    @Timeout(value = 5, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
    void responseThatNeverEndsIsCutOff() {
        CompletableFuture.runAsync(() -> {
            try (Socket socket = server.accept()) {
                socket.getOutputStream().write("HTTP/1.1 200 OK\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
                while (true) {
                    socket.getOutputStream().write('.');
                    Thread.sleep(20);
                }
            } catch (IOException | InterruptedException e) {
                // 보내는 쪽이 끊었다.
            }
        });

        assertThatThrownBy(() -> send(request("GET", "/", null), Duration.ofMillis(300)))
                .isInstanceOf(SocketTimeoutException.class);
    }

    private int send(TestRequest request, Duration timeout) throws IOException {
        return RequestSender.send(
                URI.create("http://127.0.0.1:" + server.getLocalPort()), request, "run-attack-0001", timeout);
    }

    private static TestRequest request(String method, String uri, String body) {
        Map<String, String> headers = new LinkedHashMap<>();
        headers.put("Host", "juice-shop.lab");
        headers.put("X-DefenseLoop-Test-Id", "attack-0001");
        return new TestRequest(
                "attack-0001", true, method, uri, headers, body == null ? null : body.getBytes(StandardCharsets.UTF_8));
    }

    /** 연결 하나를 받아 요청을 읽고 이 글자를 돌려준 뒤 끊는다. */
    private CompletableFuture<String> answer(String response) {
        return CompletableFuture.supplyAsync(() -> {
            try (Socket socket = server.accept()) {
                socket.setSoTimeout(300);
                ByteArrayOutputStream received = new ByteArrayOutputStream();
                InputStream in = socket.getInputStream();
                byte[] buffer = new byte[8192];
                try {
                    int read;
                    while ((read = in.read(buffer)) >= 0) {
                        received.write(buffer, 0, read);
                    }
                } catch (SocketTimeoutException e) {
                    // 요청이 끝났다. 보내는 쪽은 응답을 기다린다.
                }
                socket.getOutputStream().write(response.getBytes(StandardCharsets.US_ASCII));
                return received.toString(StandardCharsets.UTF_8);
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
        });
    }
}
