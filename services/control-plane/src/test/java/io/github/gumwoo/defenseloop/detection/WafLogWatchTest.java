package io.github.gumwoo.defenseloop.detection;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.timeout;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

import io.github.gumwoo.defenseloop.TestcontainersConfiguration;
import io.github.gumwoo.defenseloop.waflog.WafLogFormat;
import io.github.gumwoo.defenseloop.waflog.WafLogIngest;
import io.github.gumwoo.defenseloop.waflog.WafLogSource;
import io.github.gumwoo.defenseloop.waflog.WafLogUnfinishedException;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.StringReader;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.simple.JdbcClient;

/** 로그를 언제부터 읽는지와, 읽지 못했을 때. 설정이 같은 WafIncidentsTest와 컨텍스트와 DB를 같이 쓴다. */
@Import(TestcontainersConfiguration.class)
@SpringBootTest(properties = "spring.application.name=waf-incidents-test")
class WafLogWatchTest {

    private static final Duration MINUTE = Duration.ofMinutes(1);

    private static final class Logs implements WafLogSource {

        private final List<Duration> read = new ArrayList<>();
        private boolean broken;
        private int partsLeft;
        private Runnable afterEachPart = () -> {};
        private Duration maxDelay = MINUTE;

        @Override
        public String assetId() {
            return "asset-coraza-crs";
        }

        @Override
        public WafLogFormat format() {
            return WafLogFormat.CORAZA_AUDIT_JSON;
        }

        @Override
        public Duration maxDelay() {
            return maxDelay;
        }

        @Override
        public void collect(Duration period) {
            if (broken) {
                throw new IllegalStateException("Kubernetes API down");
            }
            read.add(period);
            if (partsLeft > 0) {
                partsLeft--;
                afterEachPart.run();
                throw new WafLogUnfinishedException("more to read");
            }
        }
    }

    @Autowired
    WafLogIngest ingest;

    @Autowired
    JdbcClient jdbc;

    /** 실제 시계처럼 DB(마이크로초)보다 잘다. */
    private Instant now = Instant.parse("2026-12-23T00:00:00.000000900Z");

    private final Logs logs = new Logs();
    private final WafIncidents incidents = mock();
    private final LookupIncidents lookups = mock();

    @BeforeEach
    void forgetEarlierTests() {
        jdbc.sql("DELETE FROM waf_log_read").update();
    }

    /** 새 DB에는 예전 재검증 요청의 시험 ID가 없다. 예전 로그를 읽으면 그 요청이 사건이 된다. */
    @Test
    void neverReadsWhatWasLoggedBeforeTheFirstRun() {
        try (WafLogWatch watch = watch(MINUTE)) {
            watch.run();
            pass(Duration.ofSeconds(30));
            watch.run();
            pass(MINUTE);
            watch.run();
        }
        assertThat(logs.read).containsExactly(Duration.ZERO, Duration.ofSeconds(30), Duration.ofSeconds(90));
        pass(Duration.ofSeconds(10));
        try (WafLogWatch restarted = watch(MINUTE)) {
            restarted.run();
        }
        assertThat(logs.read.getLast()).isEqualTo(Duration.ofSeconds(70));
    }

    /** AWS의 로그는 요청이 오고 몇 분 뒤에 올 수도 있다. 처음 켠 때보다 앞은 여전히 달라고 하지 않는다. */
    @Test
    void overlapsAsMuchAsTheLogsCanBeLate() {
        logs.maxDelay = Duration.ofMinutes(15);
        try (WafLogWatch watch = watch(MINUTE)) {
            watch.run();
            pass(Duration.ofMinutes(10));
            watch.run();
            pass(Duration.ofMinutes(10));
            watch.run();
            pass(MINUTE);
            watch.run();
        }
        assertThat(logs.read)
                .containsExactly(Duration.ZERO, Duration.ofMinutes(10), Duration.ofMinutes(20), Duration.ofMinutes(16));
    }

    /** 꺼진 사이에 재검증이 저장한 이벤트가 있어도, 이 기능이 마지막으로 읽은 데부터 읽는다. */
    @Test
    void readsWhatWasLoggedWhileItWasOff() throws IOException {
        try (WafLogWatch watch = watch(MINUTE)) {
            watch.run();
            pass(Duration.ofMinutes(5));
            watch.run();
        }
        pass(Duration.ofMinutes(29));
        ingest.ingest(WafLogFormat.CORAZA_AUDIT_JSON, new BufferedReader(new StringReader("""
                        {"transaction": {"id": "%s", "unix_timestamp": %d000000000, "is_interrupted": false}, "messages": []}""".formatted(
                        UUID.randomUUID(), now.getEpochSecond()))));
        pass(MINUTE);
        try (WafLogWatch restarted = watch(MINUTE)) {
            restarted.run();
        }
        assertThat(logs.read.getLast()).isEqualTo(Duration.ofMinutes(31));
    }

    /** 이 PC의 시계가 뒤로 가도, 그 시각을 다시 지날 때까지 기다리지 않는다. */
    @Test
    void clockSetBackDoesNotStopReading() {
        try (WafLogWatch watch = watch(MINUTE)) {
            watch.run();
            pass(Duration.ofHours(-2));
            watch.run();
            pass(MINUTE);
            watch.run();
            pass(MINUTE);
            watch.run();
        }
        assertThat(logs.read).containsExactly(Duration.ZERO, Duration.ZERO, MINUTE, Duration.ofMinutes(2));
    }

    @Test
    void failedReadIsMadeUpNextTimeAndGroupingGoesOn() {
        try (WafLogWatch watch = watch(MINUTE)) {
            watch.run();
            pass(MINUTE);
            watch.run();
            logs.broken = true;
            pass(MINUTE);
            watch.run();
            pass(MINUTE);
            watch.run();
            logs.broken = false;
            pass(MINUTE);
            watch.run();
        }
        assertThat(logs.read).containsExactly(Duration.ZERO, MINUTE, Duration.ofMinutes(4));
        verify(incidents, times(5)).update();
    }

    /** 나눠 읽는 동안 이미 지나온 시각의 로그가 늦게 올 수 있다. 다 읽은 때부터 겹치면 그 로그를 영영 읽지 않는다. */
    @Test
    void readingInPartsOverlapsFromWhenItBegan() {
        try (WafLogWatch watch = watch(MINUTE)) {
            watch.run();
            pass(Duration.ofMinutes(10));
            logs.broken = true;
            watch.run();
            pass(Duration.ofMinutes(5));
            watch.run();
            logs.broken = false;
            pass(Duration.ofMinutes(5));
            watch.run();
            pass(MINUTE);
            watch.run(); // 10분에 읽기 시작해 20분에 다 읽었다. 9분부터 다시 읽는다.
            pass(MINUTE);
            watch.run();
        }
        assertThat(logs.read)
                .containsExactly(Duration.ZERO, Duration.ofMinutes(20), Duration.ofMinutes(12), Duration.ofMinutes(2));
    }

    /** 밀린 로그를 두고 한 주기를 쉬면 그만큼 사건이 늦는다. 묶는 일은 다 읽기를 기다리지 않는다. */
    @Test
    void keepsReadingWithoutRestUntilItCatchesUp() {
        try (WafLogWatch watch = watch(MINUTE)) {
            watch.run();
            pass(Duration.ofMinutes(10));
            logs.partsLeft = 2;
            logs.afterEachPart = () -> pass(Duration.ofSeconds(30));
            watch.run();
            pass(MINUTE);
            watch.run(); // 10분에 읽기 시작해 11분에 다 읽었다. 9분부터 다시 읽는다.
        }
        assertThat(logs.read)
                .containsExactly(
                        Duration.ZERO,
                        Duration.ofMinutes(10),
                        Duration.ofSeconds(630),
                        Duration.ofMinutes(11),
                        Duration.ofMinutes(3));
        verify(incidents, times(5)).update();
    }

    /** 이어 읽다가 실패하면 쉰다. 호출 한도에 걸린 것이면 바로 다시 불러도 또 거절된다. */
    @Test
    void restsWhenReadingFailsPartWay() {
        logs.partsLeft = 1;
        logs.afterEachPart = () -> logs.broken = true;
        try (WafLogWatch watch = watch(MINUTE)) {
            watch.run();
        }
        assertThat(logs.read).hasSize(1);
        verify(incidents, times(2)).update();
    }

    /** 조회를 세지 못해도 로그 읽기와 규칙에 걸린 요청의 사건은 이어진다. */
    @Test
    void failureToCountLookupsStopsNothingElse() {
        doThrow(new IllegalStateException("cannot count")).when(lookups).update();
        logs.partsLeft = 1;
        try (WafLogWatch watch = watch(MINUTE)) {
            watch.run();
        }
        assertThat(logs.read).hasSize(2);
        verify(incidents, times(2)).update();
        verify(lookups, times(2)).update();
    }

    /** 묶다가 실패해도 다음 주기에 다시 돈다. */
    @Test
    void timerSurvivesAFailure() {
        doThrow(new IllegalStateException("database down")).when(incidents).update();
        try (WafLogWatch often = watch(Duration.ofMillis(10))) {
            often.start();
            verify(incidents, timeout(10_000).atLeast(3)).update();
        }
    }

    private WafLogWatch watch(Duration interval) {
        return new WafLogWatch(logs, incidents, lookups, interval, jdbc, () -> now);
    }

    private void pass(Duration time) {
        now = now.plus(time);
    }
}
