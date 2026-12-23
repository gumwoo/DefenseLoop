package io.github.gumwoo.defenseloop.waflog;

import java.sql.Array;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

/** 저장한 이벤트에서 요청마다 걸린 규칙을 읽는다. 요청을 보낸 쪽이 쓴 값(경로, 쿼리)은 주지 않는다. */
@Repository
public class RequestRules {

    /**
     * @param action WAF가 요청에 내린 동작({@link WafEvent#action})
     * @param terminatingRuleId 요청을 끝낸 규칙. AWS의 규칙 그룹이 끝냈으면 그룹이 아니라 그 안의 규칙이다. 없거나 알 수 없으면 null
     * @param matchedRuleIds 요청을 끝내지 않고 걸린 규칙
     */
    public record Request(String action, String terminatingRuleId, Set<String> matchedRuleIds) {}

    /** {@link #request}가 읽는 열. */
    static final String COLUMNS = """
            action, COALESCE(terminating_group_rule_id, terminating_rule_id) AS stopped_by,
            ARRAY(SELECT rule ->> 'ruleId' FROM jsonb_array_elements(matched_rules) AS rule) AS matched
            """;

    private static final String SELECT = "SELECT test_id, " + COLUMNS + " FROM waf_event ";

    private final JdbcClient jdbc;

    RequestRules(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    /** @param eventIds {@code waf_event.id} */
    public List<Request> of(Collection<Long> eventIds) {
        return jdbc.sql(SELECT + "WHERE id = ANY(:ids) ORDER BY id")
                .param("ids", eventIds.toArray(Long[]::new))
                .query((rs, row) -> request(rs))
                .list();
    }

    /**
     * 시험 ID마다 저장된 요청. 시험 ID는 유니크가 아니라 여럿일 수 있다. 돌려주는 키는 부르는 쪽이 준 값뿐이다.
     *
     * @return 이벤트가 없는 시험 ID는 넣지 않는다
     */
    public Map<String, List<Request>> byTestId(Collection<String> testIds) {
        Map<String, List<Request>> found = new HashMap<>();
        jdbc.sql(SELECT + "WHERE test_id = ANY(:testIds) ORDER BY id")
                .param("testIds", testIds.toArray(String[]::new))
                .query(rs -> {
                    found.computeIfAbsent(rs.getString("test_id"), id -> new ArrayList<>())
                            .add(request(rs));
                });
        return found;
    }

    static Request request(ResultSet rs) throws SQLException {
        Array matched = rs.getArray("matched");
        return new Request(
                rs.getString("action"), rs.getString("stopped_by"), Set.copyOf(List.of((String[]) matched.getArray())));
    }
}
