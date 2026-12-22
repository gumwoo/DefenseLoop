package io.github.gumwoo.defenseloop.waflog;

import java.sql.Array;
import java.util.Collection;
import java.util.List;
import java.util.Set;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

/** 저장한 이벤트에서 요청마다 걸린 규칙을 읽는다. 요청을 보낸 쪽이 쓴 값(경로, 쿼리, 시험 ID)은 주지 않는다. */
@Repository
public class RequestRules {

    /**
     * @param action WAF가 요청에 내린 동작({@link WafEvent#action})
     * @param terminatingRuleId 요청을 끝낸 규칙. 없거나 알 수 없으면 null
     * @param matchedRuleIds 요청을 끝내지 않고 걸린 규칙
     */
    public record Request(String action, String terminatingRuleId, Set<String> matchedRuleIds) {}

    private final JdbcClient jdbc;

    RequestRules(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    /** @param eventIds {@code waf_event.id} */
    public List<Request> of(Collection<Long> eventIds) {
        return jdbc.sql("""
                        SELECT action, terminating_rule_id,
                               ARRAY(SELECT rule ->> 'ruleId' FROM jsonb_array_elements(matched_rules) AS rule) AS matched
                        FROM waf_event
                        WHERE id = ANY(:ids)
                        ORDER BY id
                        """)
                .param("ids", eventIds.toArray(Long[]::new))
                .query((rs, row) -> {
                    Array matched = rs.getArray("matched");
                    return new Request(
                            rs.getString("action"), rs.getString("terminating_rule_id"), Set.copyOf(List.of((String[])
                                    matched.getArray())));
                })
                .list();
    }
}
