package io.github.gumwoo.defenseloop.detection;

import java.time.Duration;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.scheduling.support.TaskUtils;

/**
 * 주기마다 전용 스레드 하나로 도는 일.
 *
 * <p>역할 없이 띄우면 &#64;Scheduled는 WAF에 대응을 적용하고 되돌리는 워커와 스레드 하나를 나눠 쓰므로, 여기 일이 늦어지면 그 워커가 멈춘다.
 */
abstract class Watch implements AutoCloseable {

    private final Duration interval;
    private final ScheduledExecutorService timer;

    /** @param interval 한 번 끝나고 다음까지 쉬는 시간 */
    Watch(String threadName, Duration interval) {
        this.interval = interval;
        this.timer = Executors.newSingleThreadScheduledExecutor(
                Thread.ofPlatform().name(threadName).daemon().factory());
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

    abstract void run();
}
