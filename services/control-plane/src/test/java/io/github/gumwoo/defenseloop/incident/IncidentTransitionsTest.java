package io.github.gumwoo.defenseloop.incident;

import static io.github.gumwoo.defenseloop.incident.IncidentState.*;
import static io.github.gumwoo.defenseloop.incident.IncidentTransitions.Result.*;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.gumwoo.defenseloop.TestcontainersConfiguration;
import io.github.gumwoo.defenseloop.incident.IncidentTransitions.Result;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.transaction.TransactionException;
import org.springframework.transaction.support.TransactionTemplate;

/** 테스트끼리 DB를 공유하므로 사건·자산은 매번 새로 만든다. */
@Import(TestcontainersConfiguration.class)
@SpringBootTest
class IncidentTransitionsTest {

    private static final String ACTOR = "system:test";

    record AuditRow(String actor, String action, String fromState, String toState, String reason) {}

    @Autowired
    IncidentTransitions transitions;

    @Autowired
    JdbcClient jdbc;

    @Autowired
    TransactionTemplate transaction;

    static Stream<Arguments> allowedTransitions() {
        return EnumSet.allOf(IncidentState.class).stream()
                .flatMap(from -> from.nextStates().stream().map(to -> Arguments.of(from, to)));
    }

    @ParameterizedTest(name = "{0} -> {1}")
    @MethodSource("allowedTransitions")
    void everyTransitionInTheTableIsAppliedAndAudited(IncidentState from, IncidentState to) {
        UUID incident = insertIncident(from, newAsset());

        assertThat(transitions.transition(incident, from, to, ACTOR, "test")).isEqualTo(APPLIED);

        assertThat(stateOf(incident)).isEqualTo(to.name());
        assertThat(stateChangedAfterInsert(incident)).isTrue();
        assertThat(auditRows(incident))
                .containsExactly(new AuditRow(ACTOR, IncidentTransitions.ACTION, from.name(), to.name(), "test"));
    }

    @Test
    void transitionOutsideTheTableIsRejectedAndLeavesNoTrace() {
        UUID incident = insertIncident(DETECTED, null);

        assertThatThrownBy(() -> transitions.transition(incident, DETECTED, RESOLVED, ACTOR, "test"))
                .isInstanceOf(IllegalArgumentException.class);

        assertThat(stateOf(incident)).isEqualTo("DETECTED");
        assertThat(auditRows(incident)).isEmpty();
    }

    @Test
    void actorAndReasonAreRequired() {
        UUID incident = insertIncident(DETECTED, null);

        String[][] actorAndReason = {{null, "test"}, {" ", "test"}, {ACTOR, null}, {ACTOR, " "}};

        for (String[] args : actorAndReason) {
            assertThatThrownBy(() -> transitions.transition(incident, DETECTED, TRIAGED, args[0], args[1]))
                    .as("actor=%s, reason=%s", args[0], args[1])
                    .isInstanceOf(IllegalArgumentException.class);
        }
        assertThat(stateOf(incident)).isEqualTo("DETECTED");
    }

    @Test
    void exceptionLeavesCallerTransactionRollbackOnly() {
        UUID rejected = insertIncident(DETECTED, null);
        UUID other = insertIncident(DETECTED, null);

        assertThatThrownBy(() -> transaction.executeWithoutResult(status -> {
                    try {
                        transitions.transition(rejected, DETECTED, RESOLVED, ACTOR, "test");
                    } catch (IllegalArgumentException expected) {
                        // 예외를 잡아도 호출한 쪽 트랜잭션은 이미 rollback-only다.
                    }
                    transitions.transition(other, DETECTED, TRIAGED, ACTOR, "after exception");
                }))
                .isInstanceOf(TransactionException.class);

        assertThat(stateOf(other)).isEqualTo("DETECTED");
    }

    @Test
    void changingStateWithoutTargetFailsInsteadOfLookingBusy() {
        UUID incident = insertIncident(APPROVED, null);

        assertThatThrownBy(() -> transitions.transition(incident, APPROVED, APPLYING, ACTOR, "test"))
                .isInstanceOf(DataIntegrityViolationException.class)
                .isNotInstanceOf(DuplicateKeyException.class)
                .hasMessageContaining("incident_changing_has_target");

        assertThat(stateOf(incident)).isEqualTo("APPROVED");
        assertThat(auditRows(incident)).isEmpty();
    }

    @Test
    void incidentAlreadyMovedIsStaleAndLeftAlone() {
        UUID incident = insertIncident(TRIAGED, null);

        assertThat(transitions.transition(incident, DETECTED, TRIAGED, ACTOR, "test"))
                .isEqualTo(STALE);

        assertThat(stateOf(incident)).isEqualTo("TRIAGED");
        assertThat(auditRows(incident)).isEmpty();
    }

    @Test
    void unknownIncidentIsNotFound() {
        assertThat(transitions.transition(UUID.randomUUID(), DETECTED, TRIAGED, ACTOR, "test"))
                .isEqualTo(NOT_FOUND);
    }

    @Test
    void busyTargetKeepsIncidentApprovedAndCallerTransactionUsable() {
        String asset = newAsset();
        UUID first = insertIncident(APPROVED, asset);
        UUID second = insertIncident(APPROVED, asset);
        UUID other = insertIncident(DETECTED, null);
        assertThat(transitions.transition(first, APPROVED, APPLYING, ACTOR, "lock"))
                .isEqualTo(APPLIED);

        Result busy = transaction.execute(status -> {
            Result result = transitions.transition(second, APPROVED, APPLYING, ACTOR, "lock");
            transitions.transition(other, DETECTED, TRIAGED, ACTOR, "same transaction");
            return result;
        });

        assertThat(busy).isEqualTo(TARGET_BUSY);
        assertThat(stateOf(second)).isEqualTo("APPROVED");
        assertThat(auditRows(second)).isEmpty();
        assertThat(stateOf(other)).isEqualTo("TRIAGED");
    }

    @Test
    void approvedRollbackWaitsWhileAnotherIncidentChangesTheTarget() {
        String asset = newAsset();
        UUID changing = insertIncident(APPLYING, asset);
        UUID resolved = insertIncident(RESOLVED, asset);

        assertThat(transitions.transition(resolved, RESOLVED, ROLLING_BACK, ACTOR, "rollback"))
                .isEqualTo(TARGET_BUSY);
        assertThat(stateOf(resolved)).isEqualTo("RESOLVED");

        assertThat(transitions.transition(changing, APPLYING, VERIFYING, ACTOR, "applied"))
                .isEqualTo(APPLIED);
        assertThat(transitions.transition(changing, VERIFYING, RESOLVED, ACTOR, "verified"))
                .isEqualTo(APPLIED);
        assertThat(transitions.transition(resolved, RESOLVED, ROLLING_BACK, ACTOR, "rollback"))
                .isEqualTo(APPLIED);
    }

    @Test
    void rollingBackTheCallerTransactionUndoesStateAndAudit() {
        UUID incident = insertIncident(DETECTED, null);

        transaction.executeWithoutResult(status -> {
            transitions.transition(incident, DETECTED, TRIAGED, ACTOR, "test");
            status.setRollbackOnly();
        });

        assertThat(stateOf(incident)).isEqualTo("DETECTED");
        assertThat(auditRows(incident)).isEmpty();
    }

    @Test
    void onlyOneOfConcurrentTransitionsWins() throws Exception {
        UUID incident = insertIncident(DETECTED, null);
        int workers = 8;
        CountDownLatch start = new CountDownLatch(1);
        List<Future<Result>> futures = new ArrayList<>();

        try (ExecutorService pool = Executors.newFixedThreadPool(workers)) {
            for (int i = 0; i < workers; i++) {
                String actor = "system:worker-" + i;
                futures.add(pool.submit(() -> {
                    start.await();
                    return transitions.transition(incident, DETECTED, TRIAGED, actor, "race");
                }));
            }
            start.countDown();
            List<Result> results = new ArrayList<>();
            for (Future<Result> future : futures) {
                results.add(future.get());
            }

            assertThat(results).filteredOn(r -> r == APPLIED).hasSize(1);
            assertThat(results).filteredOn(r -> r == STALE).hasSize(workers - 1);
        }
        assertThat(auditRows(incident)).hasSize(1);
    }

    private String newAsset() {
        String id = "asset-" + UUID.randomUUID();
        jdbc.sql("INSERT INTO asset (id, kind, name, environment) VALUES (?, 'WAF_WEB_ACL', 'test', 'LOCAL')")
                .param(id)
                .update();
        return id;
    }

    private UUID insertIncident(IncidentState state, String targetAsset) {
        return jdbc.sql("INSERT INTO incident (dedup_key, title, state, target_asset_id) VALUES (?, 'test', ?, ?)"
                        + " RETURNING id")
                .params(UUID.randomUUID().toString(), state.name(), targetAsset)
                .query(UUID.class)
                .single();
    }

    private String stateOf(UUID incident) {
        return jdbc.sql("SELECT state FROM incident WHERE id = ?")
                .param(incident)
                .query(String.class)
                .single();
    }

    private boolean stateChangedAfterInsert(UUID incident) {
        return jdbc.sql("SELECT state_changed_at > created_at FROM incident WHERE id = ?")
                .param(incident)
                .query(Boolean.class)
                .single();
    }

    private List<AuditRow> auditRows(UUID incident) {
        return jdbc.sql("SELECT actor, action, from_state, to_state, reason FROM audit_log"
                        + " WHERE subject_type = 'incident' AND subject_id = ? ORDER BY id")
                .param(incident.toString())
                .query(AuditRow.class)
                .list();
    }
}
