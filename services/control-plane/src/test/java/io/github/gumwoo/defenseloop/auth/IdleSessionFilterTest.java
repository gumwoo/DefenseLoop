package io.github.gumwoo.defenseloop.auth;

import static org.assertj.core.api.Assertions.assertThat;

import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpSession;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockHttpSession;

class IdleSessionFilterTest {

    private final AtomicLong now = new AtomicLong(1_000_000);
    private final IdleSessionFilter filter = new IdleSessionFilter(now::get);
    private final MockHttpSession session = new MockHttpSession();

    @BeforeEach
    void oneMinuteSession() {
        session.setMaxInactiveInterval(60);
    }

    @Test
    void streamsDoNotCountAsUse() throws Exception {
        send(false);
        now.addAndGet(50_000);
        send(true);
        assertThat(session.isInvalid()).isFalse();

        now.addAndGet(11_000);
        send(true);

        assertThat(session.isInvalid()).isTrue();
    }

    @Test
    void otherRequestsKeepTheSession() throws Exception {
        send(false);
        now.addAndGet(50_000);
        send(false);
        now.addAndGet(50_000);

        send(true);

        assertThat(session.isInvalid()).isFalse();
    }

    @Test
    void backgroundReadsDoNotCountAsUse() throws Exception {
        send(false);
        now.addAndGet(50_000);
        send(background());
        assertThat(session.isInvalid()).isFalse();

        now.addAndGet(11_000);
        send(background());

        assertThat(session.isInvalid()).isTrue();
    }

    @Test
    void aSessionUsedOnlyByStreamsEnds() throws Exception {
        send(true);

        assertThat(session.isInvalid()).isTrue();
    }

    @Test
    void aSessionWithoutAnIdleLimitIsLeftAlone() throws Exception {
        session.setMaxInactiveInterval(0);
        send(false);
        now.addAndGet(86_400_000);

        send(true);

        assertThat(session.isInvalid()).isFalse();
    }

    /** 세션을 꺼낸 뒤 다른 요청이 끝낸 경우. 요청은 그대로 다음 필터로 간다. */
    @Test
    void aSessionThatJustEndedIsLeftToTheNextFilters() throws Exception {
        MockHttpServletRequest raw = stream();
        session.invalidate();
        MockFilterChain chain = new MockFilterChain();

        filter.doFilter(
                new HttpServletRequestWrapper(raw) {
                    @Override
                    public HttpSession getSession(boolean create) {
                        return session;
                    }
                },
                new MockHttpServletResponse(),
                chain);

        assertThat(chain.getRequest()).isNotNull();
    }

    private void send(boolean stream) throws Exception {
        send(stream ? stream() : new MockHttpServletRequest("GET", "/api/incidents"));
    }

    private void send(MockHttpServletRequest request) throws Exception {
        request.setSession(session);
        MockFilterChain chain = new MockFilterChain();

        filter.doFilter(request, new MockHttpServletResponse(), chain);

        assertThat(chain.getRequest()).isNotNull();
    }

    private static MockHttpServletRequest background() {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/incidents");
        request.addHeader(IdleSessionFilter.BACKGROUND, "1");
        return request;
    }

    private static MockHttpServletRequest stream() {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/incidents/events");
        request.addHeader(HttpHeaders.ACCEPT, MediaType.TEXT_EVENT_STREAM_VALUE);
        return request;
    }
}
