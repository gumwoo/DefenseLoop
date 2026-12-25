package io.github.gumwoo.defenseloop.detection;

import io.github.gumwoo.defenseloop.connectivity.ConnectivityRun;
import io.github.gumwoo.defenseloop.connectivity.ConnectivityRun.Check;
import io.github.gumwoo.defenseloop.connectivity.ConnectivityRuns;
import io.github.gumwoo.defenseloop.evidence.ConnectivityFact;
import io.github.gumwoo.defenseloop.evidence.IncidentEvidence;
import io.github.gumwoo.defenseloop.incident.DetectedIncidents;
import io.github.gumwoo.defenseloop.incident.IncidentState;
import io.github.gumwoo.defenseloop.incident.IncidentTransitions;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;
import java.util.stream.Collectors;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.transaction.support.TransactionTemplate;
import tools.jackson.databind.json.JsonMapper;

/** 허용되지 않은 통신이 열려 있는 목적지마다 사건을 하나 만들고 근거를 붙인다. 규칙은 docs/design/network-incident.md를 따른다. */
class NetworkIncidents {

    /** 근거의 내용. 읽는 쪽은 analysis의 NetworkRuleAnalysis다. */
    private record ConnectionLog(
            Instant testedAt, String source, String destination, int port, boolean allowed, String result) {}

    private static final String ACTOR = "system:detection";
    private static final JsonMapper JSON = JsonMapper.builder().build();

    private final ConnectivityRuns connectivity;
    private final IncidentEvidence evidence;
    private final DetectedIncidents incidents;
    private final IncidentTransitions transitions;
    private final JdbcClient jdbc;
    private final TransactionTemplate transaction;

    NetworkIncidents(
            ConnectivityRuns connectivity,
            IncidentEvidence evidence,
            DetectedIncidents incidents,
            IncidentTransitions transitions,
            JdbcClient jdbc,
            TransactionTemplate transaction) {
        this.connectivity = connectivity;
        this.evidence = evidence;
        this.incidents = incidents;
        this.transitions = transitions;
        this.jdbc = jdbc;
        this.transaction = transaction;
    }

    /**
     * 여러 곳에서 동시에 불러도 된다. 네임스페이스마다 하나씩만 돈다.
     *
     * @param confirmed 이 시험과 바로 앞 시험에서 모두 열려 있던, 허용되지 않은 통신
     * @param since 그 앞 시험을 시작한 때. 이 뒤에 끝난 사건은 다시 만들지 않는다
     * @param keep 사건을 만들지 않아도 시험 결과를 남길지
     */
    void record(ConnectivityRun run, List<Check> confirmed, Instant since, boolean keep) {
        transaction.executeWithoutResult(status -> {
            jdbc.sql("SELECT pg_advisory_xact_lock(hashtext('network_incident:' || :assetId))")
                    .param("assetId", connectivity.assetId())
                    .query(rs -> {});
            Map<String, List<Check>> byDestination = confirmed.stream()
                    .filter(check -> !covered(check.destination(), since))
                    .collect(Collectors.groupingBy(Check::destination, TreeMap::new, Collectors.toList()));
            if (keep || !byDestination.isEmpty()) {
                connectivity.save(run, null);
            }
            byDestination.forEach((destination, violations) -> create(run, destination, violations));
        });
    }

    /** 이 목적지의 사건이 아직 열려 있거나, 시험을 시작한 뒤에 끝났다. 뒤의 것은 고치기 전의 정책을 시험한 것일 수 있다. */
    private boolean covered(String destination, Instant since) {
        return jdbc.sql("""
                        SELECT EXISTS (
                            SELECT 1
                            FROM network_incident n
                            JOIN incident i ON i.id = n.incident_id
                            WHERE n.asset_id = :assetId AND n.destination = :destination
                              AND (i.state NOT IN ('RESOLVED', 'ROLLED_BACK') OR i.state_changed_at >= :since))
                        """)
                .param("assetId", connectivity.assetId())
                .param("destination", destination)
                .param("since", since.atOffset(ZoneOffset.UTC))
                .query(Boolean.class)
                .single();
    }

    private void create(ConnectivityRun run, String destination, List<Check> violations) {
        String sources = violations.stream().map(Check::source).collect(Collectors.joining(", "));
        String connection =
                sources + " → " + destination + ":" + violations.getFirst().port();
        UUID id = incidents.add(
                "network:" + run.id() + ":" + destination,
                "허용되지 않은 내부 통신: " + connection,
                connectivity.assetId(),
                connectivity.assetId());
        jdbc.sql("""
                        INSERT INTO network_incident (incident_id, asset_id, destination, run_id)
                        VALUES (:id, :assetId, :destination, :runId)
                        """)
                .param("id", id)
                .param("assetId", connectivity.assetId())
                .param("destination", destination)
                .param("runId", run.id())
                .update();
        List<ConnectivityFact> facts = run.checks().stream()
                .filter(check -> check.destination().equals(destination))
                .map(check -> fact(run, check))
                .toList();
        evidence.attachConnectivity(id, facts);
        move(id, "막혀 있어야 할 통신이 잇따른 시험 두 번에서 모두 열림(" + connection + ")");
    }

    private void move(UUID id, String summary) {
        boolean hasTarget = jdbc.sql("SELECT target_asset_id IS NOT NULL FROM incident WHERE id = :id")
                .param("id", id)
                .query(Boolean.class)
                .single();
        IncidentTransitions.Result result = hasTarget
                ? transitions.transition(id, IncidentState.DETECTED, IncidentState.TRIAGED, ACTOR, summary)
                : transitions.transition(
                        id,
                        IncidentState.DETECTED,
                        IncidentState.MANUAL_REQUIRED,
                        ACTOR,
                        "대상 네임스페이스가 등록된 자산이 아님(" + connectivity.assetId() + "). " + summary);
        if (result != IncidentTransitions.Result.APPLIED) {
            throw new IllegalStateException("incident " + id + " was not moved: " + result);
        }
    }

    private static ConnectivityFact fact(ConnectivityRun run, Check check) {
        ConnectionLog content = new ConnectionLog(
                run.startedAt(),
                check.source(),
                check.destination(),
                check.port(),
                check.allowed(),
                check.result().name());
        return new ConnectivityFact(run.id(), check.name(), JSON.writeValueAsString(content), run.startedAt());
    }
}
