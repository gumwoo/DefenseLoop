package io.github.gumwoo.defenseloop.analysis;

import static org.assertj.core.api.Assertions.assertThat;

import com.sun.net.httpserver.Headers;
import com.sun.net.httpserver.HttpServer;
import io.github.gumwoo.defenseloop.LoopbackServer;
import io.github.gumwoo.defenseloop.analysis.AgentClient.NoAnswer;
import io.github.gumwoo.defenseloop.contract.AnalysisRequest;
import java.net.URI;
import java.time.Duration;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;

/** 응답을 읽는 규칙은 {@link AgentAnalysisWorkerTest}가 본다. 여기서는 응답이 오지 않을 때를 본다. */
class AgentClientTest {

    private static final NoAnswer UNREACHABLE = new NoAnswer("AGENT_UNREACHABLE", false);

    @Test
    void agentThatIsNotRunningIsNotAnAnswer() {
        HttpServer server = LoopbackServer.start(exchange -> {});
        server.stop(0);

        assertThat(ask(server, Duration.ofSeconds(5))).isEqualTo(UNREACHABLE);
    }

    @Test
    void agentThatNeverAnswersIsNotWaitedForForever() {
        CountDownLatch asked = new CountDownLatch(1);
        HttpServer server = LoopbackServer.start(exchange -> asked.countDown());
        try {
            assertThat(ask(server, Duration.ofMillis(500))).isEqualTo(UNREACHABLE);
            assertThat(asked.getCount()).isZero();
        } finally {
            server.stop(0);
        }
    }

    /** 헤더만 보내고 본문을 끝내지 않는 응답에도 제한 시간이 걸린다. */
    @Test
    void responseThatNeverEndsIsNotWaitedForForever() {
        HttpServer server = LoopbackServer.start(exchange -> {
            exchange.sendResponseHeaders(200, 0);
            exchange.getResponseBody().write('{');
            exchange.getResponseBody().flush();
        });
        try {
            assertThat(ask(server, Duration.ofMillis(500))).isEqualTo(UNREACHABLE);
        } finally {
            server.stop(0);
        }
    }

    /** 앱이 꺼지는 중인지 워커가 알 수 있어야 한다. 본문을 받다 끊겨도 표시가 남는지 본다. */
    @Test
    void interruptWhileReadingTheBodyIsNotSwallowed() {
        Thread caller = Thread.currentThread();
        HttpServer server = LoopbackServer.start(exchange -> {
            exchange.sendResponseHeaders(200, 0);
            exchange.getResponseBody().write('{');
            exchange.getResponseBody().flush();
            try {
                Thread.sleep(300); // 헤더를 읽고 본문을 기다리게 된 뒤에 끊는다.
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            caller.interrupt();
        });
        try {
            assertThat(ask(server, Duration.ofSeconds(5))).isEqualTo(UNREACHABLE);
        } finally {
            assertThat(Thread.interrupted()).isTrue();
            server.stop(0);
        }
    }

    @Test
    void doesNotOfferHttp2() {
        AtomicReference<Headers> headers = new AtomicReference<>();
        HttpServer server = LoopbackServer.start(exchange -> {
            headers.set(exchange.getRequestHeaders());
            exchange.sendResponseHeaders(503, -1);
            exchange.close();
        });
        try {
            ask(server, Duration.ofSeconds(5));
        } finally {
            server.stop(0);
        }

        assertThat(headers.get()).doesNotContainKeys("Upgrade", "Http2-settings");
    }

    private static AgentClient.Reply ask(HttpServer server, Duration timeout) {
        URI url = URI.create("http://127.0.0.1:" + server.getAddress().getPort());
        return new AgentClient(url, timeout).ask(new AnalysisRequest());
    }
}
