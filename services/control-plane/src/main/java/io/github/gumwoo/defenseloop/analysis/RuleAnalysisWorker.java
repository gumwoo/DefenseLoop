package io.github.gumwoo.defenseloop.analysis;

import static io.github.gumwoo.defenseloop.incident.IncidentState.*;

import io.github.gumwoo.defenseloop.evidence.IncidentEvidence;
import io.github.gumwoo.defenseloop.incident.IncidentTransitions;
import java.util.List;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * 분석을 기다리는 사건(TRIAGED)을 정해 둔 규칙으로 분석한다. defenseloop.analysis.rules.enabled가 true일 때만 돈다.
 *
 * <p>외부를 부르지 않는 계산이라 작업 큐를 쓰지 않고, 사건 하나를 트랜잭션 하나에서 끝낸다. 도중에 앱이 죽어도 사건은 TRIAGED에 남아 다음에 다시 한다. 여럿이 같은 사건을 잡아도
 * {@link AnalysisIntake}가 하나만 받는다.
 */
@Component
@ConditionalOnProperty("defenseloop.analysis.rules.enabled")
class RuleAnalysisWorker {

    private static final Logger log = LoggerFactory.getLogger(RuleAnalysisWorker.class);

    /** @param sourceAssetId 탐지된 자산. 정해지지 않았으면 null */
    private record Waiting(UUID id, String sourceAssetId) {}

    private final JdbcClient jdbc;
    private final IncidentEvidence evidence;
    private final IncidentTransitions transitions;
    private final AnalysisIntake intake;
    private final TransactionTemplate transaction;

    RuleAnalysisWorker(
            JdbcClient jdbc,
            IncidentEvidence evidence,
            IncidentTransitions transitions,
            AnalysisIntake intake,
            TransactionTemplate transaction) {
        this.jdbc = jdbc;
        this.evidence = evidence;
        this.transitions = transitions;
        this.intake = intake;
        this.transaction = transaction;
    }

    @Scheduled(
            initialDelayString = "${defenseloop.analysis.rules.interval:5s}",
            fixedDelayString = "${defenseloop.analysis.rules.interval:5s}")
    void poll() {
        List<Waiting> waiting = jdbc.sql("""
                        SELECT id, source_asset_id FROM incident WHERE state = 'TRIAGED' ORDER BY state_changed_at, id
                        """)
                .query((rs, row) -> new Waiting(rs.getObject("id", UUID.class), rs.getString("source_asset_id")))
                .list();
        for (Waiting incident : waiting) {
            try {
                transaction.executeWithoutResult(status -> analyze(incident));
            } catch (RuntimeException e) {
                // 하나가 실패해도 나머지는 분석한다.
                log.warn("사건 {}을 분석하지 못했다. 다음에 다시 한다", incident.id(), e);
            }
        }
    }

    private void analyze(Waiting incident) {
        List<IncidentEvidence.Item> attached = evidence.collectedFor(incident.id());
        if (attached.isEmpty()) {
            transitions.transition(
                    incident.id(), TRIAGED, MANUAL_REQUIRED, AnalysisIntake.RULE_ANALYSIS, AnalysisIntake.NO_EVIDENCE);
            return;
        }
        intake.receive(incident.id(), RuleAnalysis.of(incident.id(), incident.sourceAssetId(), attached), null);
    }
}
