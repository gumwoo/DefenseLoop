package io.github.gumwoo.defenseloop.auth;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import java.io.IOException;
import java.util.function.LongSupplier;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * 스트림만 열려 있는 세션을 유휴 시간이 지나면 끝낸다.
 *
 * <p>Tomcat은 SSE 요청이 시작될 때와 끝날 때 모두 세션을 쓴 것으로 친다. 콘솔 탭을 둘 열어 두면 두 스트림이 번갈아 끝나고 다시 연결하면서 세션이 끝나지 않는다. 그래서
 * SSE가 아닌 요청이 마지막으로 온 시각을 따로 두고, SSE를 열 때 그 시각에서 유휴 시간이 지났으면 세션을 끝낸다. 세션이 끝나면 그 세션의 스트림도 모두 끝난다.
 *
 * <p>콘솔이 이벤트를 받아 다시 읽는 요청처럼 사람이 하지 않은 요청에는 {@link #BACKGROUND} 헤더가 붙는다. 이것도 SSE처럼 시각을 바꾸지 않고 유휴 시간만 본다. 세면 사건이
 * 계속 들어오는 동안 비워 둔 화면이 로그아웃되지 않는다. 헤더를 일부러 붙여도 자기 세션이 일찍 끝날 뿐이다.
 */
final class IdleSessionFilter extends OncePerRequestFilter {

    static final String LAST_USE = IdleSessionFilter.class.getName() + ".LAST_USE";

    static final String BACKGROUND = "DefenseLoop-Background";

    private final LongSupplier millis;

    IdleSessionFilter(LongSupplier millis) {
        this.millis = millis;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        HttpSession session = request.getSession(false);
        if (session != null) {
            try {
                if (isStream(request) || request.getHeader(BACKGROUND) != null) {
                    endIfIdle(session);
                } else {
                    session.setAttribute(LAST_USE, millis.getAsLong());
                }
            } catch (IllegalStateException alreadyEnded) {
                // 그 사이 다른 요청이 세션을 끝냈다. 뒤의 필터가 로그인하지 않은 요청으로 다룬다.
            }
        }
        chain.doFilter(request, response);
    }

    private void endIfIdle(HttpSession session) {
        int idleSeconds = session.getMaxInactiveInterval();
        if (idleSeconds <= 0) {
            return;
        }
        // 기록이 없으면 SSE 말고는 아무 요청도 하지 않은 세션이다.
        if (!(session.getAttribute(LAST_USE) instanceof Long lastUse)
                || millis.getAsLong() - lastUse > idleSeconds * 1000L) {
            session.invalidate();
        }
    }

    private static boolean isStream(HttpServletRequest request) {
        String accept = request.getHeader(HttpHeaders.ACCEPT);
        return accept != null && accept.contains(MediaType.TEXT_EVENT_STREAM_VALUE);
    }
}
