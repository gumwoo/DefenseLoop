package io.github.gumwoo.defenseloop.incident;

import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

/** 탐지한 것을 새 사건({@link IncidentState#DETECTED})으로 넣는다. */
@Repository
public class DetectedIncidents {

    private final JdbcClient jdbc;

    DetectedIncidents(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    /**
     * 자산이 등록돼 있지 않으면 비워 둔다. 무엇을 탐지했는지 함께 남기는 트랜잭션에서 부른다.
     *
     * @param dedupKey 같은 탐지를 다시 넣으면 예외가 나게 하는 값
     * @param sourceAssetId 탐지된 자산
     * @param targetAssetId 대응을 적용할 자산
     */
    @Transactional(propagation = Propagation.MANDATORY)
    public UUID add(String dedupKey, String title, String sourceAssetId, String targetAssetId) {
        return jdbc.sql("""
                        INSERT INTO incident (dedup_key, title, source_asset_id, target_asset_id)
                        VALUES (:dedupKey, :title, (SELECT id FROM asset WHERE id = :sourceAssetId),
                                (SELECT id FROM asset WHERE id = :targetAssetId))
                        RETURNING id
                        """)
                .param("dedupKey", dedupKey)
                .param("title", title)
                .param("sourceAssetId", sourceAssetId)
                .param("targetAssetId", targetAssetId)
                .query(UUID.class)
                .single();
    }
}
