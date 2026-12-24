package io.github.gumwoo.defenseloop.incident;

import io.github.gumwoo.defenseloop.audit.AuditFeed;
import io.github.gumwoo.defenseloop.audit.AuditPosition;
import io.github.gumwoo.defenseloop.audit.AuditRecord;
import jakarta.servlet.http.HttpSession;
import jakarta.servlet.http.HttpSessionBindingEvent;
import jakarta.servlet.http.HttpSessionBindingListener;
import java.io.IOException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.locks.LockSupport;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.SmartLifecycle;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

/**
 * 사건 상태 전이를 콘솔에 SSE로 보낸다. 원본은 audit_log이고 이벤트 ID는 {@link AuditPosition}이다. 규칙은 docs/design/incident-events.md.
 *
 * <p>구독자마다 가상 스레드 하나가 주기적으로 audit_log를 읽어 보낸다. 응답을 읽지 않는 클라이언트에 쓰기가 막혀도 그 구독자만 멈춘다.
 *
 * <p>기본 phase라 웹 서버의 graceful shutdown보다 먼저 멈춘다. 열린 스트림을 여기서 끝내지 않으면 graceful shutdown이 제한 시간까지 기다린다.
 */
@Component
@ConditionalOnProperty(name = "defenseloop.role", havingValue = "control-plane", matchIfMissing = true)
class IncidentEventStream implements SmartLifecycle {

    static final String EVENT_READY = "ready";
    static final String EVENT_TRANSITION = "incident-transition";
    private static final int BATCH = 100;
    private static final long RECONNECT_MILLIS = 3_000;
    private static final Logger log = LoggerFactory.getLogger(IncidentEventStream.class);

    private final AuditFeed feed;
    private final Duration pollInterval;
    private final long heartbeatNanos;
    private final Object lock = new Object();
    private final Set<Subscriber> subscribers = new HashSet<>();
    private boolean running;

    IncidentEventStream(
            AuditFeed feed,
            @Value("${defenseloop.incident-events.poll-interval:1s}") Duration pollInterval,
            @Value("${defenseloop.incident-events.heartbeat-interval:15s}") Duration heartbeat) {
        this.feed = feed;
        this.pollInterval = pollInterval;
        this.heartbeatNanos = heartbeat.toNanos();
    }

    /**
     * from 뒤의 전이부터 보낸다. from이 null이면 지금 이후에 확정되는 전이만 보낸다.
     *
     * <p>from이 지금의 경계보다 뒤면 이 DB에서 나온 위치가 아니다(DB를 다시 만든 경우 등). 그때는 지금 위치에서 시작하고, ready의 data로 바뀐 위치를 알린다.
     *
     * <p>session이 끝나면(로그아웃, 만료) 스트림도 끝낸다. 접근 규칙은 연결할 때만 검사하므로, 이것이 없으면 로그아웃한 뒤에도 계속 보낸다.
     */
    SseEmitter subscribe(AuditPosition from, HttpSession session) {
        AuditPosition head = feed.head();
        AuditPosition start = from == null || isAfter(from, head) ? head : from;
        // 세션 유휴 시간만큼만 연다. 더 짧으면 브라우저의 자동 재연결이 세션을 계속 연장해, 자리를 비워도 로그아웃되지 않는다.
        SseEmitter emitter = new SseEmitter(session.getMaxInactiveInterval() * 1000L);
        Subscriber subscriber = new Subscriber(emitter, start, session);
        emitter.onCompletion(subscriber::close);
        emitter.onError(error -> subscriber.close());
        emitter.onTimeout(emitter::complete);
        try {
            // 시작 위치를 이벤트 ID로 먼저 보낸다. 전이를 하나도 받기 전에 끊겨도 브라우저가 이 위치로 다시 연결한다.
            emitter.send(SseEmitter.event()
                    .name(EVENT_READY)
                    .id(start.format())
                    .reconnectTime(RECONNECT_MILLIS)
                    .data(start.format()));
        } catch (IOException e) {
            emitter.completeWithError(e);
            return emitter;
        }
        // 스레드를 시작하기 전에 붙인다. 스레드가 먼저 끝나면 세션에서 떼지 못하고 남는다.
        subscriber.endWithSession();
        synchronized (lock) {
            if (!running) {
                // 멈추는 중이다. 끊으면 브라우저가 retry 뒤에 다시 연결한다.
                subscriber.leaveSession();
                emitter.complete();
                return emitter;
            }
            subscribers.add(subscriber);
            subscriber.thread = Thread.ofVirtual().name("incident-events").start(() -> run(subscriber));
        }
        return emitter;
    }

    private static boolean isAfter(AuditPosition a, AuditPosition b) {
        return a.txId() > b.txId() || (a.txId() == b.txId() && a.id() > b.id());
    }

    /** 테스트용. 끊긴 연결의 스레드가 정리되는지 본다. */
    int subscriberCount() {
        synchronized (lock) {
            return subscribers.size();
        }
    }

    private void run(Subscriber subscriber) {
        try {
            while (!subscriber.closed) {
                try {
                    poll(subscriber);
                    if (subscriber.failing) {
                        subscriber.failing = false;
                        log.info("incident events are readable again");
                    }
                } catch (IllegalStateException e) {
                    sendFailed(subscriber, e);
                    return;
                } catch (RuntimeException e) {
                    // DB 오류 등. 다음 주기에 같은 위치부터 다시 읽는다. 구독자마다 매 주기 남기지 않도록 실패가 시작될 때만 남긴다.
                    if (!subscriber.failing) {
                        subscriber.failing = true;
                        log.warn("failed to read incident events; retrying every {}", pollInterval, e);
                    }
                }
                try {
                    // 읽기가 실패하는 동안에도 보낸다. 연결이 끊기면 다시 연결할 때 head()도 실패해 500이 되고, EventSource는 다시 연결하지 않는다.
                    heartbeatIfIdle(subscriber);
                } catch (IllegalStateException e) {
                    sendFailed(subscriber, e);
                    return;
                }
                pause(subscriber);
            }
        } catch (IOException e) {
            // 연결이 끊겼다.
        } finally {
            subscriber.leaveSession();
            synchronized (lock) {
                subscribers.remove(subscriber);
            }
            subscriber.emitter.complete();
        }
    }

    /**
     * 다음 주기까지 쉰다. stop()은 interrupt 대신 unpark로 깨운다. 가상 스레드를 interrupt하면 진행 중인 소켓 I/O가 닫혀 DB 커넥션이 버려진다.
     */
    private void pause(Subscriber subscriber) {
        long deadline = System.nanoTime() + pollInterval.toNanos();
        long remaining;
        while (!subscriber.closed && (remaining = deadline - System.nanoTime()) > 0) {
            LockSupport.parkNanos(remaining);
        }
    }

    /**
     * send()가 IOException이 아닌 실패를 IllegalStateException으로 감싸 던진다. 타임아웃 등으로 emitter가 먼저 끝난 경우도 같은 예외라, 연결이 이미 닫힌 경우가 아니면 남긴다.
     */
    private void sendFailed(Subscriber subscriber, IllegalStateException e) {
        if (!subscriber.closed) {
            log.warn("stopped sending incident events at {}", subscriber.position.format(), e);
        }
    }

    private void poll(Subscriber subscriber) throws IOException {
        List<AuditRecord> records;
        do {
            records = feed.readAfter(subscriber.position, IncidentTransitions.SUBJECT_TYPE, BATCH);
            for (AuditRecord record : records) {
                // 로그아웃하면 읽어 둔 배치라도 더 보내지 않는다.
                if (subscriber.closed) {
                    return;
                }
                if (IncidentTransitions.ACTION.equals(record.action())) {
                    subscriber.emitter.send(SseEmitter.event()
                            .name(EVENT_TRANSITION)
                            .id(record.position().format())
                            .data(IncidentTransitionEvent.from(record), MediaType.APPLICATION_JSON));
                    subscriber.lastSentNanos = System.nanoTime();
                }
                subscriber.position = record.position();
            }
        } while (records.size() == BATCH && !subscriber.closed);
    }

    private void heartbeatIfIdle(Subscriber subscriber) throws IOException {
        if (System.nanoTime() - subscriber.lastSentNanos >= heartbeatNanos) {
            // ALB 유휴 타임아웃(기본 60초)보다 자주 보내 연결이 끊기지 않게 한다. 주석 줄이라 브라우저는 이벤트로 받지 않는다.
            subscriber.emitter.send(SseEmitter.event().comment("heartbeat"));
            subscriber.lastSentNanos = System.nanoTime();
        }
    }

    @Override
    public void start() {
        synchronized (lock) {
            running = true;
        }
    }

    /** 구독자 스레드를 깨워 각자 응답을 끝내게 한다. 끝날 때까지 기다리지 않는다. 쓰기가 막힌 구독자는 그 쓰기가 끝나거나 실패한 뒤에 끝난다. */
    @Override
    public void stop() {
        List<Subscriber> open;
        synchronized (lock) {
            running = false;
            open = new ArrayList<>(subscribers);
        }
        open.forEach(Subscriber::end);
    }

    @Override
    public boolean isRunning() {
        synchronized (lock) {
            return running;
        }
    }

    /** position, lastSentNanos, failing은 구독자 스레드만 읽고 쓴다. */
    private static final class Subscriber implements HttpSessionBindingListener {
        private final SseEmitter emitter;
        private final HttpSession session;
        private final String sessionKey = "incident-events-" + UUID.randomUUID();
        private AuditPosition position;
        private long lastSentNanos = System.nanoTime();
        private boolean failing;
        private volatile boolean closed;
        private volatile Thread thread;

        private Subscriber(SseEmitter emitter, AuditPosition position, HttpSession session) {
            this.emitter = emitter;
            this.position = position;
            this.session = session;
        }

        private void endWithSession() {
            try {
                session.setAttribute(sessionKey, this);
            } catch (IllegalStateException e) {
                // 연결하는 사이에 세션이 끝났다.
                end();
            }
        }

        private void leaveSession() {
            try {
                session.removeAttribute(sessionKey);
            } catch (IllegalStateException e) {
                // 세션이 먼저 끝났다.
            }
        }

        /** 세션이 끝나면 컨테이너가 부른다. */
        @Override
        public void valueUnbound(HttpSessionBindingEvent event) {
            end();
        }

        /** 구독자 스레드를 깨워 스스로 끝내게 한다. 여기서 응답을 끝내면, 쓰기가 막힌 연결이 있을 때 부른 쪽(로그아웃 요청 등)도 함께 막힌다. */
        private void end() {
            closed = true;
            LockSupport.unpark(thread);
        }

        private void close() {
            closed = true;
        }
    }
}
