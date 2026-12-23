package io.github.gumwoo.defenseloop.waflog;

import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;
import tools.jackson.databind.json.JsonMapper;

/** waf_event에 이벤트를 넣는다. */
@Repository
class WafEventStore {

    private final JdbcClient jdbc;
    private final JsonMapper json;

    WafEventStore(JdbcClient jdbc, JsonMapper json) {
        this.jdbc = jdbc;
        this.json = json;
    }

    /** 넣었으면 true, 같은 (source, sourceEventId)가 이미 있으면 false. */
    boolean insert(WafEvent event) {
        int rows = jdbc.sql("""
                        INSERT INTO waf_event (source, source_event_id, occurred_at, test_id, action, terminating_rule_id,
                                               terminating_rule_type, terminating_group_rule_id, matched_rules,
                                               matched_data, rate_based_rules, labels, http_method, path, query,
                                               client_ip, web_acl_id)
                        VALUES (:source, :sourceEventId, :occurredAt, :testId, :action, :terminatingRuleId,
                                :terminatingRuleType, :terminatingGroupRuleId, CAST(:matchedRules AS jsonb),
                                CAST(:matchedData AS jsonb), CAST(:rateBasedRules AS jsonb), CAST(:labels AS jsonb),
                                :method, :path, :query, :clientIp, :webAclId)
                        ON CONFLICT (source, source_event_id) DO NOTHING
                        """)
                .param("source", event.source().name())
                .param("sourceEventId", event.sourceEventId())
                .param("occurredAt", OffsetDateTime.ofInstant(event.occurredAt(), ZoneOffset.UTC))
                .param("testId", event.testId())
                .param("action", event.action())
                .param("terminatingRuleId", event.terminatingRuleId())
                .param("terminatingRuleType", event.terminatingRuleType())
                .param("terminatingGroupRuleId", event.terminatingGroupRuleId())
                .param("matchedRules", json.writeValueAsString(event.matchedRules()))
                .param("matchedData", json.writeValueAsString(event.matchedData()))
                .param("rateBasedRules", json.writeValueAsString(event.rateBasedRules()))
                .param("labels", json.writeValueAsString(event.labels()))
                .param("method", event.request().method())
                .param("path", event.request().path())
                .param("query", event.request().query())
                .param("clientIp", event.request().clientIp())
                .param("webAclId", event.webAclId())
                .update();
        return rows == 1;
    }
}
