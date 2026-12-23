package io.github.gumwoo.defenseloop.collector;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.gumwoo.defenseloop.collector.CatalogFeed.Catalog;
import io.github.gumwoo.defenseloop.evidence.VulnerabilityFact;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Arrays;
import java.util.Set;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** KEV와 EPSS의 형식 검사. 응답은 실제로 받은 것을 줄인 것이다(src/test/resources/collector/README.md). */
class CatalogFeedTest {

    private static final String KEV = FakeSources.fixture("kev.json");
    private static final String EPSS = FakeSources.fixture("epss.csv");

    private final FakeSources sources = new FakeSources();

    @AfterEach
    void stop() {
        sources.close();
    }

    private Catalog kev(String body, String... tracked) {
        sources.put("/kev.json", body);
        return new KevFeed(SourceClient.create(), sources.uri("/kev.json")).fetch(Set.of(tracked));
    }

    private Catalog epss(String csv, String... tracked) {
        return epss(FakeSources.gzip(csv), tracked);
    }

    private Catalog epss(byte[] body, String... tracked) {
        sources.put("/epss_scores-current.csv.gz", 200, body);
        return new EpssFeed(SourceClient.create(), sources.uri("/epss_scores-current.csv.gz"), 10_000)
                .fetch(Set.of(tracked));
    }

    private static VulnerabilityFact fact(Catalog catalog, String cveId) {
        return catalog.facts().stream()
                .filter(fact -> fact.cveId().equals(cveId))
                .findFirst()
                .orElseThrow();
    }

    private static JsonNode content(Catalog catalog, String cveId) {
        return JsonMapper.shared().readTree(fact(catalog, cveId).content());
    }

    // ---- KEV

    @Test
    void kevStoresEveryListedCveWithTheCatalogVersion() {
        Catalog catalog = kev(KEV);

        assertThat(catalog.recordCount()).isEqualTo(3);
        assertThat(catalog.publishedAt()).isEqualTo(Instant.parse("2026-12-22T17:44:22.387Z"));
        assertThat(catalog.failures()).isEmpty();
        assertThat(catalog.facts())
                .extracting(VulnerabilityFact::cveId)
                .containsExactlyInAnyOrder("CVE-2021-44228", "CVE-2023-4863", "CVE-2026-138442");
        assertThat(fact(catalog, "CVE-2021-44228").sourceRef()).endsWith("/kev.json catalogVersion=2026.12.22");
        JsonNode log4j = content(catalog, "CVE-2021-44228");
        assertThat(log4j.get("listed").booleanValue()).isTrue();
        assertThat(log4j.get("dateAdded").stringValue()).isEqualTo("2021-12-10");
        assertThat(log4j.get("knownRansomwareCampaignUse").stringValue()).isEqualTo("Known");
    }

    @Test
    void trackedCveMissingFromKevIsRecordedAsNotListed() {
        Catalog catalog = kev(KEV, "CVE-2021-44228", "CVE-2015-9235");

        assertThat(catalog.facts()).hasSize(4);
        assertThat(fact(catalog, "CVE-2015-9235").content())
                .isEqualTo("{\"cveId\":\"CVE-2015-9235\",\"listed\":false}");
    }

    /** 읽지 못한 항목이 바로 그 CVE일 수 있다. */
    @Test
    void unreadableKevEntryStopsAbsenceFromBeingRecorded() {
        Catalog catalog = kev(KEV.replace("\"CVE-2023-4863\"", "\"CVE-2023-48 63\""), "CVE-2023-4863", "CVE-2015-9235");

        assertThat(catalog.failures()).hasSize(1).first().asString().contains("CVE ID가 아님");
        assertThat(catalog.facts())
                .extracting(VulnerabilityFact::cveId)
                .containsExactlyInAnyOrder("CVE-2021-44228", "CVE-2026-138442");
    }

    @Test
    void kevThatIsCutShortOrNotACatalogIsRejected() {
        assertThatThrownBy(() -> kev(KEV.replace("\"count\": 3", "\"count\": 4")))
                .isInstanceOf(SourceException.class)
                .hasMessage("count는 4인데 항목은 3건");
        assertThatThrownBy(() -> kev(KEV.substring(0, KEV.length() / 2)))
                .isInstanceOf(SourceException.class)
                .hasMessage("JSON이 아님");
        assertThatThrownBy(() -> kev("<html>점검 중</html>")).hasMessage("JSON이 아님");
        assertThatThrownBy(() -> kev("")).isInstanceOf(SourceException.class);
        assertThatThrownBy(() -> kev("[]")).hasMessage("JSON 객체가 아님");
        assertThatThrownBy(() -> kev("{}")).isInstanceOf(SourceException.class);
        assertThatThrownBy(() -> kev("""
                        {"catalogVersion": "x", "dateReleased": "2026-12-22T00:00:00Z", "count": 0,
                         "vulnerabilities": []}""")).hasMessage("count는 0인데 항목은 0건");
    }

    // ---- EPSS

    @Test
    void epssKeepsOnlyTheProbabilityOfTrackedCves() {
        Catalog catalog = epss(EPSS, "CVE-2021-44228", "CVE-2023-21178");

        assertThat(catalog.recordCount()).isEqualTo(5);
        assertThat(catalog.publishedAt()).isEqualTo(Instant.parse("2026-12-22T12:00:22Z"));
        assertThat(catalog.failures()).isEmpty();
        assertThat(catalog.facts()).hasSize(2);
        VulnerabilityFact log4j = fact(catalog, "CVE-2021-44228");
        assertThat(log4j.content())
                .isEqualTo("{\"cveId\":\"CVE-2021-44228\",\"epss\":0.99999,\"modelVersion\":\"v2026.06.15\"}");
        assertThat(log4j.sourceRef())
                .isEqualTo(sources.uri("/epss_scores-2026-12-22.csv.gz").toString());
    }

    @Test
    void cveWithoutAnEpssScoreIsNotZero() {
        assertThat(content(epss(EPSS, "CVE-2099-0001"), "CVE-2099-0001")
                        .get("epss")
                        .isNull())
                .isTrue();
    }

    @Test
    void smallEpssScoreInScientificNotationIsReadAsIs() {
        String csv = EPSS.replace("CVE-2023-4863,0.99979", "CVE-2023-4863,4e-05");

        assertThat(fact(epss(csv, "CVE-2023-4863"), "CVE-2023-4863").content()).contains("\"epss\":0.00004,");
    }

    @Test
    void brokenEpssRowStopsAbsenceFromBeingRecorded() {
        for (String broken : new String[] {
            "CVE-2023-4863,,0.9",
            "CVE-2023-4863,1.5,0.9",
            "CVE-2023-4863,NaN,0.9",
            "CVE-2023-4863,1e-999,0.9",
            "CVE-2023"
        }) {
            Catalog catalog =
                    epss(EPSS.replace("CVE-2023-4863,0.99979,0.99979", broken), "CVE-2021-44228", "CVE-2023-4863");

            assertThat(catalog.failures()).as(broken).containsExactly("6번째 줄의 형식이 틀림");
            assertThat(catalog.facts())
                    .as(broken)
                    .extracting(VulnerabilityFact::cveId)
                    .containsExactly("CVE-2021-44228");
        }
    }

    @Test
    void epssThatIsNotTheDailyFileIsRejected() {
        byte[] packed = FakeSources.gzip(EPSS);
        byte[] cut = Arrays.copyOf(packed, packed.length / 2);

        assertThatThrownBy(() -> epss(cut)).hasMessage("gzip이 아니거나 잘림");
        assertThatThrownBy(() -> epss(EPSS.getBytes(StandardCharsets.UTF_8))).hasMessage("gzip이 아니거나 잘림");
        assertThatThrownBy(() -> epss("cve,epss,percentile\nCVE-2021-44228,1,1\n"))
                .hasMessage("EPSS CSV의 머리글이 아님");
        assertThatThrownBy(() -> epss(EPSS.lines().limit(2).reduce("", (a, b) -> a + b + "\n")))
                .hasMessage("점수가 한 건도 없음");
        assertThatThrownBy(() -> epss("a".repeat(1_000_000))).hasMessage("압축을 푼 크기가 10000바이트보다 큼");
    }
}
