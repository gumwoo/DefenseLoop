package io.github.gumwoo.defenseloop.collector;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.gumwoo.defenseloop.collector.CatalogFeed.Catalog;
import io.github.gumwoo.defenseloop.evidence.VulnerabilityFact;
import java.time.Duration;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;

/**
 * 실제 소스에서 한 번씩 받아 읽어 본다. DB는 쓰지 않는다. NVD는 NVD_API_KEY가 있으면 그 키로, 없으면 키 없이 한 건만 부른다.
 *
 * <p>DEFENSELOOP_LIVE_SOURCES=true ./gradlew test --tests '*.LiveSourcesTest' --info
 */
@EnabledIfEnvironmentVariable(named = "DEFENSELOOP_LIVE_SOURCES", matches = "true")
class LiveSourcesTest {

    private static final String LOG4J = "CVE-2021-44228";

    private static VulnerabilityFact log4jIn(Catalog catalog) {
        assertThat(catalog.failures()).isEmpty();
        return catalog.facts().stream()
                .filter(fact -> fact.cveId().equals(LOG4J))
                .findFirst()
                .orElseThrow();
    }

    private static void print(VulnerabilityFact fact) {
        System.out.println(fact.sourceRef());
        System.out.println(fact.content());
    }

    @Test
    void kev() {
        Catalog catalog = new KevFeed(SourceClient.create(), KevFeed.FEED).fetch(Set.of());
        System.out.println("KEV " + catalog.publishedAt() + " " + catalog.recordCount() + "건");
        print(log4jIn(catalog));
        assertThat(catalog.facts()).hasSize(catalog.recordCount());
    }

    @Test
    void epss() {
        Catalog catalog = new EpssFeed(SourceClient.followingRedirects(), EpssFeed.FEED).fetch(Set.of(LOG4J));
        System.out.println("EPSS " + catalog.publishedAt() + " " + catalog.recordCount() + "건");
        print(log4jIn(catalog));
    }

    @Test
    void cveList() {
        print(new CveListFeed(SourceClient.create(), CveListFeed.RECORDS, Duration.ZERO).fetch(LOG4J));
    }

    @Test
    void nvd() {
        String key = System.getenv().getOrDefault("NVD_API_KEY", "");
        SourceClient http = SourceClient.withHeaders(CollectorConfiguration.nvdHeaders(key));
        VulnerabilityFact fact = new NvdFeed(http, NvdFeed.API, Duration.ZERO).fetch("CVE-2015-9235");
        System.out.println(key.isEmpty() ? "NVD 키 없음" : "NVD 키 있음");
        print(fact);
    }
}
