package io.github.gumwoo.defenseloop.incident;

import io.github.gumwoo.defenseloop.audit.AuditPosition;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

@RestController
@ConditionalOnProperty(name = "defenseloop.role", havingValue = "control-plane", matchIfMissing = true)
class IncidentEventController {

    private final IncidentEventStream stream;

    IncidentEventController(IncidentEventStream stream) {
        this.stream = stream;
    }

    /**
     * 사건 상태 전이 스트림. 다시 연결하면 브라우저가 보내는 Last-Event-ID 뒤의 전이부터 보낸다.
     *
     * <p>쿼리 파라미터 lastEventId도 받는다. 200이 아닌 응답을 받은 EventSource는 다시 연결하지 않으므로 콘솔이 새로 만들어야 하는데, 그때는 헤더를 넣을 수 없다.
     * 둘 다 있으면 헤더를 쓴다. 자동 재연결 때 헤더가 더 최신이기 때문이다.
     */
    @GetMapping(path = "/api/incidents/events", produces = MediaType.TEXT_EVENT_STREAM_VALUE)
    SseEmitter events(
            @RequestHeader(name = "Last-Event-ID", required = false) String header,
            @RequestParam(name = "lastEventId", required = false) String param,
            HttpServletRequest request) {
        // 접근 검사를 지난 뒤 세션이 끝났을 수 있다. HttpSession 인자로 받으면 그때 새 세션을 만들어, 로그아웃한 화면에 스트림이 열린다.
        HttpSession session = request.getSession(false);
        if (session == null) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED);
        }
        String lastEventId = header != null && !header.isEmpty() ? header : param;
        if (lastEventId == null || lastEventId.isEmpty()) {
            return stream.subscribe(null, session);
        }
        AuditPosition from;
        try {
            from = AuditPosition.parse(lastEventId);
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "invalid Last-Event-ID");
        }
        return stream.subscribe(from, session);
    }
}
