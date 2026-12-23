package io.github.gumwoo.defenseloop.detection;

import io.github.gumwoo.defenseloop.waflog.WafLogSource;
import java.time.Duration;
import java.time.Instant;
import java.time.InstantSource;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.scheduling.support.TaskUtils;

/**
 * WAF 하나의 로그를 주기마다 읽고 사건으로 묶는다.
 *
 * <p>전용 스레드 하나로 돈다. &#64;Scheduled는 WAF에 대응을 적용하고 되돌리는 워커와 스레드 하나를 나눠 쓰므로, 로그를 읽는 요청이 늦어지면 그 워커가 멈춘다.
 */
class WafLogWatch implements AutoCloseable {

    /** 앞서 읽은 데와 이만큼 겹쳐 읽는다. 로그는 요청이 끝난 뒤에 남고, 이쪽과 WAF의 시계도 조금 다르다. */
    private static final Duration OVERLAP = Duration.ofMinutes(1);

    private static final Logger log = LoggerFactory.getLogger(WafLogWatch.class);

    private final WafLogSource logs;
    private final WafIncidents incidents;
    private final Duration interval;
    private final JdbcClient jdbc;
    private final InstantSource clock;
    private final ScheduledExecutorService timer = Executors.newSingleThreadScheduledExecutor(
            Thread.ofPlatform().name("waf-log-watch").daemon().factory());

    WafLogWatch(WafLogSource logs, WafIncidents incidents, Duration interval, JdbcClient jdbc, InstantSource clock) {
        this.logs = logs;
        this.incidents = incidents;
        this.interval = interval;
        this.jdbc = jdbc;
        this.clock = clock;
    }

    @EventListener(ApplicationReadyEvent.class)
    void start() {
        // 예외가 밖으로 나가면 타이머가 조용히 멈춘다.
        timer.scheduleWithFixedDelay(
                TaskUtils.decorateTaskWithErrorHandler(this::run, null, true),
                0,
                interval.toMillis(),
                TimeUnit.MILLISECONDS);
    }

    @Override
    public void close() {
        timer.shutdownNow();
    }

    void run() {
        // DB는 마이크로초로 반올림한다. 그대로 넣으면 읽어 온 시각이 지금보다 뒤가 되어, 처음 읽을 때 기간이 음수가 될 수 있다.
        Instant now = clock.instant().truncatedTo(ChronoUnit.MICROS);
        try {
            logs.collect(Duration.between(startingPoint(now), now));
            jdbc.sql("UPDATE waf_log_read SET read_until = :now WHERE asset_id = :assetId")
                    .param("now", now.atOffset(ZoneOffset.UTC))
                    .param("assetId", logs.assetId())
                    .update();
        } catch (RuntimeException e) {
            if (Thread.currentThread().isInterrupted()) {
                return; // 앱이 꺼지는 중이다.
            }
            // 재검증이 저장한 로그도 있으므로 묶는 일은 계속한다.
            log.warn("{}의 로그를 읽지 못했다. 다음에 같은 자리부터 다시 읽는다", logs.assetId(), e);
        }
        incidents.update();
    }

    /**
     * 지난번에 읽은 데부터 읽는다. 처음이면 지금부터 읽는다. 새 DB에는 예전에 보낸 재검증 요청의 시험 ID가 없어서, 거슬러 읽으면 그 요청이 사건이 된다.
     *
     * <p>적어 둔 시각이 지금보다 뒤면 이쪽 시계가 뒤로 간 것이다. 지금으로 고쳐 적는다. 그대로 두면 시계가 그 시각을 지날 때까지 아무것도 읽지 못한다.
     */
    private Instant startingPoint(Instant now) {
        return jdbc.sql("""
                        INSERT INTO waf_log_read AS r (asset_id, started_at, read_until) VALUES (:assetId, :now, :now)
                        ON CONFLICT (asset_id) DO UPDATE
                            SET started_at = LEAST(r.started_at, :now), read_until = LEAST(r.read_until, :now)
                        RETURNING GREATEST(started_at, read_until - make_interval(secs => :overlap))
                        """)
                .param("assetId", logs.assetId())
                .param("now", now.atOffset(ZoneOffset.UTC))
                .param("overlap", OVERLAP.toSeconds())
                .query(OffsetDateTime.class)
                .single()
                .toInstant();
    }
}
