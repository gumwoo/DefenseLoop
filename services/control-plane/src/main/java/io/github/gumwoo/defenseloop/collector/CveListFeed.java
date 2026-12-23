package io.github.gumwoo.defenseloop.collector;

import io.github.gumwoo.defenseloop.evidence.VulnerabilityFact;
import io.github.gumwoo.defenseloop.evidence.VulnerabilitySource;
import java.net.URI;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

/** CVE List V5의 레코드 하나. CVE를 만든 곳(CNA)과 CISA-ADP가 적은 영향 범위·CVSS·SSVC를 제공자와 함께 저장한다. */
final class CveListFeed implements RecordFeed {

    static final URI RECORDS = URI.create("https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/");

    /** CISA-ADP의 orgId. shortName은 스키마에서 없어도 되는 필드라 이것으로 알아본다. */
    private static final String CISA_ADP = "134c704f-9b21-4f2e-91b3-4a467353bcc0";

    private final SourceClient http;
    private final URI records;
    private final Duration pause;

    CveListFeed(SourceClient http, URI records, Duration pause) {
        this.http = http;
        this.records = records;
        this.pause = pause;
    }

    @Override
    public VulnerabilitySource source() {
        return VulnerabilitySource.CVELIST;
    }

    @Override
    public Duration pause() {
        return pause;
    }

    @Override
    public VulnerabilityFact fetch(String cveId) {
        URI uri = records.resolve(path(cveId));
        JsonNode record = Json.readObject(http.get(uri));
        JsonNode metadata = record.path("cveMetadata");
        if (!cveId.equals(Json.text(metadata, "cveId"))) {
            throw new SourceException("다른 CVE의 레코드가 옴");
        }
        String state = Json.text(metadata, "state");
        // 스키마에서 없어도 되는 필드다.
        boolean dated = metadata.has("dateUpdated");
        String sourceRef = dated ? uri + " dateUpdated=" + Json.time(metadata, "dateUpdated") : uri.toString();

        ObjectNode content = Json.object().put("cveId", cveId).put("state", state);
        JsonNode cna = record.path("containers").path("cna");
        if (!cna.isObject()) {
            throw new SourceException("containers.cna가 없음");
        }
        Json.copy(cna, content, "title");
        Json.copyEnglish(
                Json.optionalObjects(cna, state.equals("REJECTED") ? "rejectedReasons" : "descriptions"), content);
        putProviderData(record, cna, content);
        return new VulnerabilityFact(
                cveId, sourceRef, dated ? Json.time(metadata, "dateUpdated") : null, Json.write(content));
    }

    private static void putProviderData(JsonNode record, JsonNode cna, ObjectNode content) {
        List<JsonNode> containers = new ArrayList<>();
        containers.add(cna);
        containers.addAll(Json.optionalObjects(record.path("containers"), "adp"));

        ArrayNode affected = Json.array();
        ArrayNode cvss = Json.array();
        ObjectNode ssvc = Json.object();
        for (JsonNode container : containers) {
            JsonNode metadata = container.path("providerMetadata");
            String orgId = Json.text(metadata, "orgId");
            String provider = metadata.path("shortName").asString(orgId);
            for (JsonNode product : Json.optionalObjects(container, "affected")) {
                affected.add(Json.object().put("provider", provider).set("product", product));
            }
            for (JsonNode metric : Json.optionalObjects(container, "metrics")) {
                metric.properties().stream()
                        .filter(entry -> entry.getKey().startsWith("cvssV"))
                        .forEach(entry -> cvss.add(cvss(provider, entry.getValue())));
                JsonNode other = metric.path("other");
                if (orgId.equals(CISA_ADP) && other.path("type").asString("").equals("ssvc")) {
                    // [{"Exploitation": "active"}, {"Automatable": "yes"}, …]. 평가한 시각은 뺀다. 결정이 같으면 같은 근거다.
                    List<JsonNode> options = Json.optionalObjects(other.path("content"), "options");
                    if (options.isEmpty()) {
                        throw new SourceException("ssvc의 options가 없음");
                    }
                    options.forEach(
                            option -> option.properties().forEach(entry -> ssvc.set(entry.getKey(), entry.getValue())));
                }
            }
        }
        Json.putOrMarkMissing(content, "affected", affected);
        Json.putOrMarkMissing(content, "cvss", cvss);
        Json.putOrMarkMissing(content, "ssvc", ssvc);
    }

    private static ObjectNode cvss(String provider, JsonNode score) {
        ObjectNode cvss = Json.object().put("provider", provider);
        Json.copyCvss(score, cvss);
        return cvss;
    }

    /** CVE-2021-44228은 2021/44xxx/CVE-2021-44228.json에 있다. */
    private static String path(String cveId) {
        String[] parts = cveId.split("-");
        return parts[1] + "/" + parts[2].substring(0, parts[2].length() - 3) + "xxx/" + cveId + ".json";
    }
}
