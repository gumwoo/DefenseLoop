package io.github.gumwoo.defenseloop.collector;

import io.github.gumwoo.defenseloop.evidence.VulnerabilityFact;
import io.github.gumwoo.defenseloop.evidence.VulnerabilitySource;
import java.net.URI;
import java.time.Duration;
import java.util.List;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * NVD CVE API 2.0. CVSS와 CPE를 보탠다.
 *
 * <p>NVD는 일부 CVE만 보강하므로 CVSS·CPE가 없는 것이 정상이다. 그 사실을 notProvided로 남긴다. 위험이 낮다는 뜻이 아니다.
 */
final class NvdFeed implements RecordFeed {

    static final URI API = URI.create("https://services.nvd.nist.gov/rest/json/cves/2.0");

    private final SourceClient http;
    private final URI api;
    private final Duration pause;

    NvdFeed(SourceClient http, URI api, Duration pause) {
        this.http = http;
        this.api = api;
        this.pause = pause;
    }

    @Override
    public VulnerabilitySource source() {
        return VulnerabilitySource.NVD;
    }

    @Override
    public Duration pause() {
        return pause;
    }

    @Override
    public VulnerabilityFact fetch(String cveId) {
        URI uri = URI.create(api + "?cveId=" + cveId);
        List<JsonNode> found = Json.optionalObjects(Json.readObject(get(uri)), "vulnerabilities");
        if (found.isEmpty()) {
            throw new SourceException("NVD에 레코드가 없음");
        }
        JsonNode cve = found.getFirst().path("cve");
        if (found.size() > 1 || !cveId.equals(Json.text(cve, "id"))) {
            throw new SourceException("다른 CVE의 레코드가 옴");
        }

        ObjectNode content = Json.object().put("cveId", cveId).put("vulnStatus", Json.text(cve, "vulnStatus"));
        ArrayNode cvss = Json.array();
        // {"cvssMetricV31": [{source, type, cvssData}], "ssvcV203": [...], …}. CVSS가 아닌 것도 섞여 있다.
        JsonNode metrics = cve.path("metrics");
        if (!metrics.isMissingNode() && !metrics.isObject()) {
            throw new SourceException("metrics가 객체가 아님");
        }
        metrics.propertyNames().stream()
                .filter(name -> name.startsWith("cvssMetric"))
                .sorted()
                .forEach(name -> Json.optionalObjects(metrics, name).forEach(metric -> cvss.add(cvss(metric))));
        Json.putOrMarkMissing(content, "cvss", cvss);
        ArrayNode cpe = Json.array();
        Json.optionalObjects(cve, "configurations").forEach(cpe::add);
        Json.putOrMarkMissing(content, "cpe", cpe);
        return new VulnerabilityFact(
                cveId,
                uri + " lastModified=" + Json.time(cve, "lastModified"),
                Json.time(cve, "lastModified"),
                Json.write(content));
    }

    /** 주소는 하나고 CVE는 쿼리로만 다르다. 받지 못하면 이 CVE가 아니라 키·주소·한도 문제로 본다. 아니면 틀린 키로 모든 CVE를 부르게 된다. */
    private byte[] get(URI uri) {
        try {
            return http.get(uri);
        } catch (SourceException e) {
            throw new SourceException.Unavailable(e.getMessage());
        }
    }

    /** source로 NVD가 매긴 점수(nvd@nist.gov)인지 다른 곳의 점수를 옮긴 것인지 구분한다. */
    private static ObjectNode cvss(JsonNode metric) {
        ObjectNode cvss = Json.object();
        Json.copy(metric, cvss, "source", "type", "baseSeverity"); // CVSS 2.0만 등급이 cvssData 밖에 있다.
        Json.copyCvss(metric.path("cvssData"), cvss);
        return cvss;
    }
}
