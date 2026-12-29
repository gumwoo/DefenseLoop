package io.github.gumwoo.defenseloop.waflog;

import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.List;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcOperations;
import org.springframework.jdbc.core.namedparam.SqlParameterSource;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.support.TransactionTemplate;
import tools.jackson.databind.json.JsonMapper;

/** waf_event에 이벤트를 넣는다. */
@Repository
class WafEventStore {

    private static final Logger log = LoggerFactory.getLogger(WafEventStore.class);

    private final NamedParameterJdbcOperations jdbc;
    private final TransactionTemplate transaction;
    private final JsonMapper json;

    WafEventStore(NamedParameterJdbcOperations jdbc, TransactionTemplate transaction, JsonMapper json) {
        this.jdbc = jdbc;
        this.transaction = transaction;
        this.json = json;
    }

    /**
     * 한꺼번에 보내 한 트랜잭션으로 넣는다. 한 줄씩 보내면 줄마다 DB에 다녀오고 커밋하느라 몇 배로 오래 걸린다(docs/improvements/IMP-002).
     *
     * <p>받은 순서대로 넣는다. 같은 시각의 요청은 id로 앞뒤를 가린다({@link IncidentRequests#ungrouped}).
     *
     * @return 새로 넣은 수. 같은 (source, sourceEventId)가 이미 있는 것은 넣지 않는다
     */
    int insert(List<WafEvent> events) {
        try {
            return transaction.execute(status -> send(events));
        } catch (DataAccessException e) {
            // DB가 받지 않는 줄이 있거나, 같은 로그를 넣는 다른 역할과 서로 기다렸다(교착). 묶음은 모두 취소됐다.
            // 한 줄씩 다시 넣어 앞의 줄까지는 남긴다. 줄 때문이었으면 그 줄에서 다시 실패한다.
            // 예외의 메시지에는 로그 값이 들어갈 수 있어 남기지 않는다.
            log.warn(
                    "storing {} WAF events one by one after the batch failed: {}",
                    events.size(),
                    e.getClass().getSimpleName());
            return events.stream().mapToInt(event -> send(List.of(event))).sum();
        }
    }

    private int send(List<WafEvent> events) {
        int[] rows = jdbc.batchUpdate("""
                INSERT INTO waf_event (source, source_event_id, occurred_at, test_id, action, terminating_rule_id,
                                       terminating_rule_type, terminating_group_rule_id, matched_rules,
                                       matched_data, rate_based_rules, labels, http_method, path, query,
                                       client_ip, account_hmac, response_status, web_acl_id)
                VALUES (:source, :sourceEventId, :occurredAt, :testId, :action, :terminatingRuleId,
                        :terminatingRuleType, :terminatingGroupRuleId, CAST(:matchedRules AS jsonb),
                        CAST(:matchedData AS jsonb), CAST(:rateBasedRules AS jsonb), CAST(:labels AS jsonb),
                        :method, :path, :query, :clientIp, :accountHmac, :responseStatus, :webAclId)
                ON CONFLICT (source, source_event_id) DO NOTHING
                """, events.stream().map(this::parameters).toArray(SqlParameterSource[]::new));
        // 줄마다 1(넣음)이나 0(이미 있음)이다. 드라이버의 reWriteBatchedInserts를 켜면 이 수를 알 수 없다. 기본은 꺼져 있다.
        return Arrays.stream(rows).sum();
    }

    private SqlParameterSource parameters(WafEvent event) {
        return new MapSqlParameterSource()
                .addValue("source", event.source().name())
                .addValue("sourceEventId", event.sourceEventId())
                .addValue("occurredAt", OffsetDateTime.ofInstant(event.occurredAt(), ZoneOffset.UTC))
                .addValue("testId", event.testId())
                .addValue("action", event.action())
                .addValue("terminatingRuleId", event.terminatingRuleId())
                .addValue("terminatingRuleType", event.terminatingRuleType())
                .addValue("terminatingGroupRuleId", event.terminatingGroupRuleId())
                .addValue("matchedRules", json.writeValueAsString(event.matchedRules()))
                .addValue("matchedData", json.writeValueAsString(event.matchedData()))
                .addValue("rateBasedRules", json.writeValueAsString(event.rateBasedRules()))
                .addValue("labels", json.writeValueAsString(event.labels()))
                .addValue("method", event.request().method())
                .addValue("path", event.request().path())
                .addValue("query", event.request().query())
                .addValue("clientIp", event.request().clientIp())
                .addValue("accountHmac", event.accountHmac())
                .addValue("responseStatus", event.responseStatus())
                .addValue("webAclId", event.webAclId());
    }
}
