package io.github.gumwoo.defenseloop.detection;

import io.github.gumwoo.defenseloop.evidence.IncidentEvidence;
import io.github.gumwoo.defenseloop.evidence.WafLogFact;
import io.github.gumwoo.defenseloop.incident.DetectedIncidents;
import io.github.gumwoo.defenseloop.incident.IncidentState;
import io.github.gumwoo.defenseloop.incident.IncidentTransitions;
import io.github.gumwoo.defenseloop.waflog.IncidentRequests;
import io.github.gumwoo.defenseloop.waflog.IncidentRequests.Picked;
import io.github.gumwoo.defenseloop.waflog.IncidentRequests.Selection;
import io.github.gumwoo.defenseloop.waflog.IncidentRequests.Ungrouped;
import io.github.gumwoo.defenseloop.waflog.LookupRequests;
import io.github.gumwoo.defenseloop.waflog.LookupRequests.Lookup;
import io.github.gumwoo.defenseloop.waflog.WafEvent;
import io.github.gumwoo.defenseloop.waflog.WafLogFormat;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.transaction.support.TransactionTemplate;
import tools.jackson.databind.json.JsonMapper;

/**
 * WAF 하나의 저장된 로그를 사건으로 묶고, 요청이 모이면 그 가운데 일부를 근거로 붙인다. 규칙은 docs/design/waf-incident.md를 따른다.
 *
 * <p>요청마다 한 번만 보므로 {@link LookupIncidents}가 셀 조회 값도 여기서 뽑아 적는다. 규칙에 걸리지 않은 요청도 적는다.
 *
 * <p>여러 곳에서 동시에 불러도 된다. WAF마다 하나씩만 돈다.
 */
class WafIncidents {

    /**
     * @param source 이 WAF의 로그 형식
     * @param wafAssetId 대응을 적용할 자산(asset.id)
     * @param appAssetId WAF 뒤에 있는, 요청을 받은 자산(asset.id)
     */
    record Waf(WafLogFormat source, String wafAssetId, String appAssetId) {}

    /** 뜻은 {@link DetectionConfiguration.Properties}의 같은 이름과 같다. */
    record Limits(Duration gathering, int maxEvidence, int maxOpenPaths) {}

    /** 근거의 내용. 막은 규칙이 없으면 stoppedBy가 null이다. IP는 넣지 않는다. */
    private record RequestLog(
            Instant occurredAt,
            String method,
            String path,
            String query,
            String action,
            String stoppedBy,
            List<String> matchedRules,
            List<WafEvent.MatchedData> matchedData) {}

    /** @param endedAt 끝난 시각. 열려 있으면 null */
    private record Latest(UUID incidentId, Instant endedAt) {

        /** 끝난 뒤의 요청은 새 사건이다. 끝나기 전의 요청이 늦게 들어온 것은 그 사건에 센다. */
        boolean covers(Ungrouped request) {
            return endedAt == null || !request.occurredAt().isAfter(endedAt);
        }
    }

    private static final String ACTOR = "system:detection";
    private static final int BATCH = 1_000;
    private static final JsonMapper JSON = JsonMapper.builder().build();

    private final Waf waf;
    private final Limits limits;
    private final LookupValues lookupValues;
    private final IncidentRequests requests;
    private final LookupRequests lookupRequests;
    private final IncidentEvidence evidence;
    private final DetectedIncidents incidents;
    private final IncidentTransitions transitions;
    private final JdbcClient jdbc;
    private final TransactionTemplate transaction;

    WafIncidents(
            Waf waf,
            Limits limits,
            LookupValues lookupValues,
            IncidentRequests requests,
            LookupRequests lookupRequests,
            IncidentEvidence evidence,
            DetectedIncidents incidents,
            IncidentTransitions transitions,
            JdbcClient jdbc,
            TransactionTemplate transaction) {
        this.waf = waf;
        this.limits = limits;
        this.lookupValues = lookupValues;
        this.requests = requests;
        this.lookupRequests = lookupRequests;
        this.evidence = evidence;
        this.incidents = incidents;
        this.transitions = transitions;
        this.jdbc = jdbc;
        this.transaction = transaction;
    }

    /** 아직 보지 않은 이벤트를 모두 묶고, 요청을 다 모은 사건에 근거를 붙인다. */
    void update() {
        int seen;
        do {
            seen = transaction.execute(status -> groupBatch());
        } while (seen == BATCH);
        boolean triaged;
        do {
            triaged = transaction.execute(status -> triageNext());
        } while (triaged);
    }

    /** 커밋할 때까지 이 WAF를 다루는 것은 하나뿐이다. 둘이 돌면 같은 묶음의 사건을 두 개 만든다. */
    private void lock() {
        jdbc.sql("SELECT pg_advisory_xact_lock(hashtext('waf_incident:' || :source))")
                .param("source", waf.source().name())
                .query(rs -> {});
    }

    // ---- 사건으로 묶기

    /** @return 이번에 본 이벤트 수 */
    private int groupBatch() {
        lock();
        List<Ungrouped> batch = requests.ungrouped(waf.source(), BATCH);
        Set<Long> used =
                evidence.usedWafEvents(batch.stream().map(Ungrouped::id).toList());
        Set<String> replayed = replayed(batch);
        Map<RequestGroup, Latest> latest = new HashMap<>();
        Map<UUID, List<Long>> counted = new HashMap<>();
        List<Long> ignored = new ArrayList<>();
        List<Lookup> lookups = new ArrayList<>();
        for (Ungrouped request : batch) {
            // 재검증 요청의 시험 ID는 보낸 뒤에는 남이 베낄 수 있다. 가장 이른 하나만 재검증 요청으로 본다.
            boolean replay = request.firstOfTestId() && replayed.contains(request.testId());
            if (!replay) {
                lookupValues.of(request).ifPresent(lookups::add);
            }
            Optional<RequestGroup> group =
                    replay || used.contains(request.id()) ? Optional.empty() : RequestGroup.of(request);
            if (group.isEmpty()) {
                ignored.add(request.id());
            } else {
                counted.computeIfAbsent(incidentOf(group.get(), request, latest), id -> new ArrayList<>())
                        .add(request.id());
            }
        }
        if (!lookups.isEmpty()) {
            lookupRequests.mark(lookups);
        }
        if (!ignored.isEmpty()) {
            requests.markGrouped(ignored, null);
        }
        counted.forEach((incidentId, eventIds) -> {
            requests.markGrouped(eventIds, incidentId);
            jdbc.sql("UPDATE waf_incident SET request_count = request_count + :added WHERE incident_id = :id")
                    .param("added", eventIds.size())
                    .param("id", incidentId)
                    .update();
        });
        return batch.size();
    }

    private Set<String> replayed(List<Ungrouped> batch) {
        return jdbc.sql("SELECT test_id FROM replay_request WHERE test_id = ANY(:testIds)")
                .param(
                        "testIds",
                        batch.stream()
                                .map(Ungrouped::testId)
                                .filter(Objects::nonNull)
                                .toArray(String[]::new))
                .query(String.class)
                .set();
    }

    private UUID incidentOf(RequestGroup group, Ungrouped request, Map<RequestGroup, Latest> latest) {
        Optional<UUID> own = covering(group, request, latest);
        if (own.isPresent()) {
            return own.get();
        }
        // 이 경로의 사건이 끝난 뒤 다시 온 요청은, 자리가 있으면 여러 경로 사건에 묻히지 않고 새 사건이 된다.
        boolean newPath = latest.get(group) == null;
        boolean full = openPaths(group) >= limits.maxOpenPaths();
        RequestGroup target = full ? group.ofManyPaths() : group;
        if (newPath || full) {
            Optional<UUID> many = covering(group.ofManyPaths(), request, latest);
            if (many.isPresent()) {
                return many.get();
            }
        }
        UUID created = create(target, request);
        latest.put(target, new Latest(created, null));
        return created;
    }

    private Optional<UUID> covering(RequestGroup group, Ungrouped request, Map<RequestGroup, Latest> latest) {
        return Optional.ofNullable(latest.computeIfAbsent(group, this::latest))
                .filter(found -> found.covers(request))
                .map(Latest::incidentId);
    }

    /** @return 이 묶음으로 가장 나중에 만든 사건. 없으면 null */
    private Latest latest(RequestGroup group) {
        return withRules(group, """
                        SELECT i.id, CASE WHEN i.state IN ('RESOLVED', 'ROLLED_BACK') THEN i.state_changed_at END AS ended_at
                        FROM waf_incident w
                        JOIN incident i ON i.id = w.incident_id
                        WHERE w.source = :source AND w.blocked = :blocked AND w.rule_ids = CAST(:ruleIds AS text[])
                          AND w.http_method IS NOT DISTINCT FROM CAST(:method AS text)
                          AND w.path_pattern IS NOT DISTINCT FROM CAST(:path AS text)
                        ORDER BY i.created_at DESC
                        LIMIT 1
                        """)
                .param("method", group.method())
                .param("path", group.pathPattern())
                .query((rs, row) -> {
                    OffsetDateTime endedAt = rs.getObject("ended_at", OffsetDateTime.class);
                    return new Latest(rs.getObject("id", UUID.class), endedAt == null ? null : endedAt.toInstant());
                })
                .optional()
                .orElse(null);
    }

    /** 규칙과 통과 여부가 같고 경로가 정해진, 아직 끝나지 않은 사건의 수. */
    private int openPaths(RequestGroup group) {
        return withRules(group, """
                        SELECT count(*)
                        FROM waf_incident w
                        JOIN incident i ON i.id = w.incident_id
                        WHERE w.source = :source AND w.blocked = :blocked AND w.rule_ids = CAST(:ruleIds AS text[])
                          AND w.path_pattern IS NOT NULL AND i.state NOT IN ('RESOLVED', 'ROLLED_BACK')
                        """).query(Integer.class).single();
    }

    /** 어느 WAF인지와, 묶음의 통과 여부와 규칙을 넣은 문장. */
    private JdbcClient.StatementSpec withRules(RequestGroup group, String sql) {
        return jdbc.sql(sql)
                .param("source", waf.source().name())
                .param("blocked", group.blocked())
                .param("ruleIds", group.ruleIds().toArray(String[]::new));
    }

    private UUID create(RequestGroup group, Ungrouped first) {
        UUID id = incidents.add("waf-event:" + first.id(), group.title(), waf.appAssetId(), waf.wafAssetId());
        withRules(group, """
                        INSERT INTO waf_incident (incident_id, source, http_method, path_pattern, blocked, rule_ids)
                        VALUES (:id, :source, CAST(:method AS text), CAST(:path AS text), :blocked, :ruleIds)
                        """)
                .param("id", id)
                .param("method", group.method())
                .param("path", group.pathPattern())
                .update();
        return id;
    }

    // ---- 근거 붙이기

    /** 요청을 다 모은 사건 하나에 근거를 붙이고 다음 상태로 옮긴다. 그 뒤에 온 요청은 수만 센다. 승인한 사람이 본 근거가 바뀌지 않게 한다. */
    private boolean triageNext() {
        lock();
        record Due(UUID id, boolean hasTarget, int requestCount) {}
        Optional<Due> next = jdbc.sql("""
                        SELECT i.id, i.target_asset_id IS NOT NULL AS has_target, w.request_count
                        FROM waf_incident w
                        JOIN incident i ON i.id = w.incident_id
                        WHERE w.source = :source AND i.state = 'DETECTED'
                          AND i.created_at <= now() - make_interval(secs => :gathering)
                        ORDER BY i.created_at, i.id
                        LIMIT 1
                        """)
                .param("source", waf.source().name())
                .param("gathering", limits.gathering().toMillis() / 1000.0)
                .query((rs, row) -> new Due(
                        rs.getObject("id", UUID.class), rs.getBoolean("has_target"), rs.getInt("request_count")))
                .optional();
        if (next.isEmpty()) {
            return false;
        }
        Due due = next.get();
        Selection selection = requests.select(due.id(), limits.maxEvidence());
        int attached = selection.picked().size();
        evidence.attach(
                due.id(), selection.picked().stream().map(WafIncidents::fact).toList());
        jdbc.sql("UPDATE waf_incident SET attached_count = :attached WHERE incident_id = :id")
                .param("attached", attached)
                .param("id", due.id())
                .update();
        String summary = "요청 %d건(서로 다른 요청 %d가지) 가운데 %d건을 근거로 붙이고 %d건은 붙이지 않음"
                .formatted(due.requestCount(), selection.kinds(), attached, due.requestCount() - attached);
        IncidentTransitions.Result result = due.hasTarget()
                ? transitions.transition(due.id(), IncidentState.DETECTED, IncidentState.TRIAGED, ACTOR, summary)
                : transitions.transition(
                        due.id(),
                        IncidentState.DETECTED,
                        IncidentState.MANUAL_REQUIRED,
                        ACTOR,
                        "대상 WAF가 등록된 자산이 아님(" + waf.wafAssetId() + "). " + summary);
        if (result != IncidentTransitions.Result.APPLIED) {
            throw new IllegalStateException("incident " + due.id() + " was not moved: " + result);
        }
        return true;
    }

    private static WafLogFact fact(Picked request) {
        RequestLog content = new RequestLog(
                request.occurredAt(),
                request.method(),
                request.path(),
                request.query(),
                request.rules().action(),
                request.rules().terminatingRuleId(),
                request.rules().matchedRuleIds().stream().sorted().toList(),
                request.matchedData());
        return new WafLogFact(
                request.id(), request.sourceEventId(), JSON.writeValueAsString(content), request.ingestedAt());
    }
}
