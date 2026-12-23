package io.github.gumwoo.defenseloop.collector;

import io.github.gumwoo.defenseloop.evidence.VulnerabilityFact;
import io.github.gumwoo.defenseloop.evidence.VulnerabilitySource;
import java.time.Instant;
import java.util.List;
import java.util.Set;

/** 파일 하나에 모든 CVE가 들어 있는 소스(KEV, EPSS). */
interface CatalogFeed {

    /**
     * @param publishedAt 파일의 시각
     * @param recordCount 파일의 전체 건수
     * @param facts 대상 CVE의 내용. 읽지 못한 항목이 있으면 "없음"은 넣지 않는다
     * @param failures 읽지 못한 항목
     */
    record Catalog(Instant publishedAt, int recordCount, List<VulnerabilityFact> facts, List<String> failures) {}

    VulnerabilitySource source();

    /**
     * @param tracked 파일에 없으면 "없음"을 기록할 CVE
     * @throws SourceException 파일을 받지 못했거나 전체 형식이 틀림
     */
    Catalog fetch(Set<String> tracked);
}
