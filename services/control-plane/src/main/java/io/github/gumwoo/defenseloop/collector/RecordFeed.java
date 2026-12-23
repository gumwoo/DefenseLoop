package io.github.gumwoo.defenseloop.collector;

import io.github.gumwoo.defenseloop.evidence.VulnerabilityFact;
import io.github.gumwoo.defenseloop.evidence.VulnerabilitySource;
import java.time.Duration;

/** CVE를 한 건씩 받는 소스(CVE List, NVD). */
interface RecordFeed {

    VulnerabilitySource source();

    /** 요청 사이에 쉬는 시간. */
    Duration pause();

    /** @throws SourceException 받지 못했거나, 레코드가 없거나, 형식이 틀림 */
    VulnerabilityFact fetch(String cveId);
}
