package io.github.gumwoo.defenseloop.collector;

import io.github.gumwoo.defenseloop.evidence.VulnerabilityFact;
import io.github.gumwoo.defenseloop.evidence.VulnerabilitySource;
import java.net.URI;
import java.time.Instant;
import java.time.LocalDate;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;

/** CISA KEV JSON 피드. 목록에 있는 모든 CVE를 저장한다. */
final class KevFeed implements CatalogFeed {

    static final URI FEED =
            URI.create("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json");

    private final SourceClient http;
    private final URI feed;

    KevFeed(SourceClient http, URI feed) {
        this.http = http;
        this.feed = feed;
    }

    @Override
    public VulnerabilitySource source() {
        return VulnerabilitySource.KEV;
    }

    @Override
    public Catalog fetch(Set<String> tracked) {
        JsonNode catalog = Json.readObject(http.get(feed));
        String version = Json.text(catalog, "catalogVersion");
        Instant releasedAt = Json.time(catalog, "dateReleased");
        List<JsonNode> entries = Json.optionalArray(catalog, "vulnerabilities");
        int count = Json.count(catalog, "count");
        if (entries.isEmpty() || entries.size() != count) {
            throw new SourceException("count는 " + count + "인데 항목은 " + entries.size() + "건");
        }

        String sourceRef = feed + " catalogVersion=" + version;
        List<VulnerabilityFact> facts = new ArrayList<>();
        List<String> failures = new ArrayList<>();
        Set<String> listed = new HashSet<>();
        for (int i = 0; i < entries.size(); i++) {
            try {
                VulnerabilityFact fact = listed(entries.get(i), sourceRef, releasedAt);
                if (!listed.add(fact.cveId())) {
                    throw new SourceException(fact.cveId() + "가 두 번 나옴");
                }
                facts.add(fact);
            } catch (SourceException e) {
                failures.add((i + 1) + "번째 항목: " + e.getMessage());
            }
        }
        if (failures.isEmpty()) {
            for (String cveId : tracked) {
                if (!listed.contains(cveId)) {
                    ObjectNode content = Json.object().put("cveId", cveId).put("listed", false);
                    facts.add(new VulnerabilityFact(cveId, sourceRef, releasedAt, Json.write(content)));
                }
            }
        }
        return new Catalog(releasedAt, count, facts, failures);
    }

    private static VulnerabilityFact listed(JsonNode entry, String sourceRef, Instant releasedAt) {
        String cveId = Json.text(entry, "cveID");
        if (!Json.CVE_ID.matcher(cveId).matches()) {
            throw new SourceException("cveID가 CVE ID가 아님");
        }
        try {
            LocalDate.parse(Json.text(entry, "dateAdded"));
        } catch (DateTimeParseException e) {
            throw new SourceException(cveId + "의 dateAdded가 날짜가 아님");
        }
        ObjectNode content = Json.object().put("cveId", cveId).put("listed", true);
        Json.copy(
                entry,
                content,
                "vendorProject",
                "product",
                "vulnerabilityName",
                "dateAdded",
                "shortDescription",
                "requiredAction",
                "dueDate",
                "knownRansomwareCampaignUse",
                "forensicTriage",
                "notes",
                "cwes");
        return new VulnerabilityFact(cveId, sourceRef, releasedAt, Json.write(content));
    }
}
