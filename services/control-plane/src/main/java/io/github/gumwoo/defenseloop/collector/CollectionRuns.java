package io.github.gumwoo.defenseloop.collector;

import io.github.gumwoo.defenseloop.collector.CatalogFeed.Catalog;
import io.github.gumwoo.defenseloop.evidence.VulnerabilityEvidence.Stored;
import io.github.gumwoo.defenseloop.evidence.VulnerabilitySource;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.Optional;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

/** 수집 실행 기록(collection_run). */
@Repository
class CollectionRuns {

    enum Outcome {
        SUCCEEDED,
        PARTIAL,
        FAILED
    }

    /**
     * 끝난 실행의 결과.
     *
     * @param catalog 파일 하나로 받는 소스가 받은 파일. 받지 못했거나 CVE마다 받는 소스면 null
     * @param failed 받지 못했거나 읽지 못한 수
     * @param error SUCCEEDED가 아니면 이유
     */
    record Result(Outcome outcome, Catalog catalog, Stored stored, int failed, String error) {}

    /** @param recordCount 받은 파일의 전체 건수. CVE마다 받는 소스면 0 */
    record Success(Instant startedAt, int recordCount) {}

    private final JdbcClient jdbc;

    CollectionRuns(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    long start(VulnerabilitySource source, Instant at) {
        return jdbc.sql("INSERT INTO collection_run (source, started_at) VALUES (:source, :at) RETURNING id")
                .param("source", source.name())
                .param("at", timestamp(at))
                .query(Long.class)
                .single();
    }

    void finish(long id, Instant at, Result result) {
        Catalog catalog = result.catalog();
        jdbc.sql("""
                        UPDATE collection_run
                        SET finished_at = :at, outcome = :outcome, error = :error, failed = :failed,
                            added = :added, changed = :changed, unchanged = :unchanged, outdated = :outdated,
                            published_at = CAST(:publishedAt AS timestamptz), record_count = CAST(:recordCount AS integer)
                        WHERE id = :id
                        """)
                .param("id", id)
                .param("at", timestamp(at))
                .param("outcome", result.outcome().name())
                .param("error", result.error())
                .param("failed", result.failed())
                .param("added", result.stored().added())
                .param("changed", result.stored().changed())
                .param("unchanged", result.stored().unchanged())
                .param("outdated", result.stored().outdated())
                .param("publishedAt", catalog == null ? null : timestamp(catalog.publishedAt()))
                .param("recordCount", catalog == null ? null : catalog.recordCount())
                .update();
    }

    /** 결과와 상관없이 마지막으로 끝난 시각. */
    Optional<Instant> lastFinishedAt(VulnerabilitySource source) {
        return jdbc.sql("""
                        SELECT finished_at FROM collection_run
                        WHERE source = :source AND finished_at IS NOT NULL
                        ORDER BY finished_at DESC LIMIT 1
                        """)
                .param("source", source.name())
                .query(OffsetDateTime.class)
                .optional()
                .map(OffsetDateTime::toInstant);
    }

    Optional<Success> lastSuccess(VulnerabilitySource source) {
        return jdbc.sql("""
                        SELECT started_at, record_count FROM collection_run
                        WHERE source = :source AND outcome = 'SUCCEEDED'
                        ORDER BY finished_at DESC LIMIT 1
                        """)
                .param("source", source.name())
                .query((rs, row) -> new Success(
                        rs.getObject("started_at", OffsetDateTime.class).toInstant(), rs.getInt("record_count")))
                .optional();
    }

    private static OffsetDateTime timestamp(Instant instant) {
        return instant.atOffset(ZoneOffset.UTC);
    }
}
