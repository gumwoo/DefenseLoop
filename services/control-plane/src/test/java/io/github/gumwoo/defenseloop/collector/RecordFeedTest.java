package io.github.gumwoo.defenseloop.collector;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.gumwoo.defenseloop.evidence.VulnerabilityFact;
import java.time.Duration;
import java.time.Instant;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

/** CVE List와 NVD 레코드의 형식 검사. 응답은 실제로 받은 것을 줄인 것이다(src/test/resources/collector/README.md). */
class RecordFeedTest {

    private static final String LOG4J = "CVE-2021-44228";

    private final FakeSources sources = new FakeSources();

    @AfterEach
    void stop() {
        sources.close();
    }

    private VulnerabilityFact cveList(String path, String cveId, String body) {
        sources.put("/cves/" + path, body);
        return new CveListFeed(SourceClient.create(), sources.uri("/cves/"), Duration.ZERO).fetch(cveId);
    }

    private VulnerabilityFact nvd(String body) {
        sources.put("/nvd?cveId=" + LOG4J, body);
        return new NvdFeed(SourceClient.create(), sources.uri("/nvd"), Duration.ZERO).fetch(LOG4J);
    }

    private static JsonNode content(VulnerabilityFact fact) {
        return JsonMapper.shared().readTree(fact.content());
    }

    // ---- CVE List

    @Test
    void cveListKeepsWhatEachProviderSaid() {
        VulnerabilityFact fact =
                cveList("2024/3xxx/CVE-2024-3400.json", "CVE-2024-3400", FakeSources.fixture("CVE-2024-3400.json"));

        assertThat(fact.publishedAt()).isEqualTo(Instant.parse("2025-10-21T23:05:21.315Z"));
        assertThat(fact.sourceRef())
                .isEqualTo(sources.uri("/cves/2024/3xxx/CVE-2024-3400.json") + " dateUpdated=2025-10-21T23:05:21.315Z");
        JsonNode content = content(fact);
        assertThat(content.get("state").stringValue()).isEqualTo("PUBLISHED");
        assertThat(content.get("title").stringValue()).startsWith("PAN-OS: Arbitrary File Creation");
        assertThat(content.get("description").stringValue()).startsWith("A command injection");
        assertThat(content.get("affected")).hasSize(2);
        assertThat(content.at("/affected/0/provider").stringValue()).isEqualTo("palo_alto");
        assertThat(content.at("/affected/1/provider").stringValue()).isEqualTo("CISA-ADP");
        assertThat(content.at("/affected/1/product/versions/0/lessThan").stringValue())
                .isEqualTo("10.2.9-h1");
        assertThat(content.at("/cvss/0/vectorString").stringValue())
                .isEqualTo("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H");
        assertThat(content.get("ssvc").toString())
                .isEqualTo("{\"Automatable\":\"yes\",\"Exploitation\":\"active\",\"Technical Impact\":\"total\"}");
        assertThat(content.has("notProvided")).isFalse();
    }

    @Test
    void cveListMarksWhatNobodyProvided() {
        JsonNode content = content(
                cveList("2015/9xxx/CVE-2015-9235.json", "CVE-2015-9235", FakeSources.fixture("CVE-2015-9235.json")));

        assertThat(content.get("affected")).isNotEmpty();
        assertThat(content.get("notProvided").toString()).isEqualTo("[\"cvss\",\"ssvc\"]");
    }

    @Test
    void rejectedCveKeepsItsStateAndReason() {
        JsonNode content = content(
                cveList("2023/4xxx/CVE-2023-4881.json", "CVE-2023-4881", FakeSources.fixture("CVE-2023-4881.json")));

        assertThat(content.get("state").stringValue()).isEqualTo("REJECTED");
        assertThat(content.get("description").stringValue()).isNotBlank();
        assertThat(content.get("notProvided")).hasSize(3);
    }

    /** 참조 링크나 SSVC 평가 시각만 바뀌면 같은 근거다. */
    @Test
    void changeInAnUnusedFieldKeepsTheSameContent() {
        String path = "2024/3xxx/CVE-2024-3400.json";
        String original = FakeSources.fixture("CVE-2024-3400.json");
        String touched = original.replace("2025-10-21T23:05:21.315Z", "2026-01-01T00:00:00.000Z")
                .replace("2024-04-17T04:00:13.543064Z", "2026-01-01T00:00:00.000000Z")
                .replace("https://security.paloaltonetworks.com/CVE-2024-3400", "https://example.com/other");
        assertThat(touched).isNotEqualTo(original);

        assertThat(cveList(path, "CVE-2024-3400", touched).content())
                .isEqualTo(cveList(path, "CVE-2024-3400", original).content());
    }

    @Test
    void cveListRecordThatCannotBeTrustedIsRejected() {
        String path = "2021/44xxx/CVE-2021-44228.json";
        String record = FakeSources.fixture("CVE-2021-44228.json");

        assertThatThrownBy(() -> cveList(path, LOG4J, FakeSources.fixture("CVE-2024-3400.json")))
                .hasMessage("다른 CVE의 레코드가 옴");
        assertThatThrownBy(() -> cveList(path, LOG4J, record.replace("\"cna\"", "\"cnb\"")))
                .hasMessage("containers.cna가 없음");
        // 형식이 바뀐 것을 "영향 범위 없음"으로 저장하지 않는다.
        assertThatThrownBy(() ->
                        cveList(path, LOG4J, record.replaceFirst("\"affected\": \\[", "\"affected\": {}, \"x\": [")))
                .hasMessage("affected가 배열이 아님");
        assertThatThrownBy(() ->
                        cveList(path, LOG4J, record.replaceFirst("\"dateUpdated\": \"2025", "\"dateUpdated\": \"어제")))
                .hasMessage("dateUpdated가 시각이 아님");
        assertThatThrownBy(() -> new CveListFeed(SourceClient.create(), sources.uri("/cves/"), Duration.ZERO)
                        .fetch("CVE-2099-0001"))
                .hasMessage("HTTP 404");
        assertThat(sources.requested).last().isEqualTo("/cves/2099/0xxx/CVE-2099-0001.json");
    }

    /** 점수 없는 항목을 넣으면 CVSS가 있는 것으로, 선택지 없는 SSVC를 넘기면 SSVC가 없는 것으로 읽힌다. */
    @Test
    void scoreOrDecisionWithoutItsValueIsAFailure() {
        String path = "2024/3xxx/CVE-2024-3400.json";
        String record = FakeSources.fixture("CVE-2024-3400.json");
        String nvd = FakeSources.fixture("nvd-CVE-2021-44228.json");

        assertThatThrownBy(() -> cveList(path, "CVE-2024-3400", record.replace("\"baseScore\"", "\"score\"")))
                .hasMessage("baseScore가 0~10의 수가 아님");
        assertThatThrownBy(() -> cveList(path, "CVE-2024-3400", record.replace("\"options\"", "\"choices\"")))
                .hasMessage("ssvc의 options가 없음");
        assertThatThrownBy(() -> nvd(nvd.replace("\"cvssData\"", "\"cvss\""))).hasMessage("vectorString가 없음");
    }

    /** 형식이 바뀐 것을 "제공하지 않음"으로 저장하지 않는다. */
    @Test
    void cveListPartsOfAnotherShapeAreAFailure() {
        ObjectNode record = (ObjectNode) JsonMapper.shared().readTree(FakeSources.fixture("CVE-2024-3400.json"));
        ObjectNode cna = (ObjectNode) record.at("/containers/cna");
        JsonNode metrics = cna.get("metrics");
        String path = "2024/3xxx/CVE-2024-3400.json";

        cna.putArray("metrics").add("x");
        assertThatThrownBy(() -> cveList(path, "CVE-2024-3400", record.toString()))
                .hasMessage("metrics에 객체가 아닌 항목이 있음");
        cna.set("metrics", metrics);
        for (JsonNode ssvc : record.findValues("content")) {
            ((ObjectNode) ssvc).putArray("options").add("active");
        }
        assertThatThrownBy(() -> cveList(path, "CVE-2024-3400", record.toString()))
                .hasMessage("options에 객체가 아닌 항목이 있음");
    }

    /** shortName은 스키마에서 없어도 된다. 없다고 CISA의 SSVC를 "제공하지 않음"으로 적지 않는다. */
    @Test
    void cisaIsRecognizedWithoutItsShortName() {
        String record = FakeSources.fixture("CVE-2024-3400.json").replace("\"shortName\": \"CISA-ADP\",", "");

        JsonNode content = content(cveList("2024/3xxx/CVE-2024-3400.json", "CVE-2024-3400", record));

        assertThat(content.get("ssvc")).hasSize(3);
        assertThat(content.at("/affected/1/provider").stringValue()).isEqualTo("134c704f-9b21-4f2e-91b3-4a467353bcc0");
    }

    // ---- NVD

    @Test
    void nvdKeepsWhoScoredAndTheCpeConditions() {
        VulnerabilityFact fact = nvd(FakeSources.fixture("nvd-CVE-2021-44228.json"));

        assertThat(fact.publishedAt()).isEqualTo(Instant.parse("2026-08-11T19:33:44.513Z"));
        JsonNode content = content(fact);
        assertThat(content.get("vulnStatus").stringValue()).isEqualTo("Analyzed");
        assertThat(content.get("cvss")).hasSize(3);
        assertThat(content.at("/cvss/0/version").stringValue()).isEqualTo("2.0");
        assertThat(content.at("/cvss/0/baseSeverity").stringValue()).isEqualTo("HIGH");
        assertThat(content.at("/cvss/1/source").stringValue()).isEqualTo("nvd@nist.gov");
        assertThat(content.at("/cvss/1/baseScore").doubleValue()).isEqualTo(10.0);
        assertThat(content.at("/cpe/0/nodes/0/cpeMatch/0/versionEndExcluding").stringValue())
                .isEqualTo("2.7.0");
        assertThat(content.has("notProvided")).isFalse();
    }

    @Test
    void nvdRecordWithoutEnrichmentIsStoredAsNotProvided() {
        JsonNode response = JsonMapper.shared().readTree(FakeSources.fixture("nvd-CVE-2021-44228.json"));
        ObjectNode cve = (ObjectNode) response.at("/vulnerabilities/0/cve");
        cve.put("vulnStatus", "Awaiting Analysis").remove("configurations");
        ((ObjectNode) cve.get("metrics")).retain("ssvcV203"); // CVSS는 빼고 SSVC만 남긴다
        assertThat(cve.get("metrics")).hasSize(1);

        assertThat(nvd(response.toString()).content())
                .isEqualTo(
                        "{\"cveId\":\"CVE-2021-44228\",\"notProvided\":[\"cvss\",\"cpe\"],\"vulnStatus\":\"Awaiting Analysis\"}");
    }

    @ParameterizedTest
    @ValueSource(strings = {"[]", "\"error\"", "[{\"cvssMetricV31\": []}]", "{\"cvssMetricV31\": [10.0]}"})
    void nvdMetricsOfAnotherShapeAreAFailure(String metrics) {
        assertThatThrownBy(() -> nvd("""
                                {"vulnerabilities": [{"cve": {"id": "%s", "vulnStatus": "Analyzed",
                                 "lastModified": "2026-01-01T00:00:00.000", "metrics": %s}}]}""".formatted(LOG4J, metrics)))
                .isInstanceOf(SourceException.class)
                .hasMessageContaining("객체가 아");
    }

    /** 키가 틀렸을 때의 상태 코드가 무엇이든 모든 CVE를 부르지 않고 멈춰야 한다. */
    @Test
    void anyNvdErrorStatusMeansTheSourceIsUnavailable() {
        assertThatThrownBy(() -> new NvdFeed(SourceClient.create(), sources.uri("/nvd"), Duration.ZERO).fetch(LOG4J))
                .isInstanceOf(SourceException.Unavailable.class)
                .hasMessage("HTTP 404");
    }

    /** 결과 0건은 아직 올라오지 않은 것일 수 있다. "CVSS 없음"으로 저장하지 않는다. */
    @Test
    void emptyNvdResultIsAFailure() {
        assertThatThrownBy(() -> nvd("{\"totalResults\": 0, \"vulnerabilities\": []}"))
                .hasMessage("NVD에 레코드가 없음");
    }
}
