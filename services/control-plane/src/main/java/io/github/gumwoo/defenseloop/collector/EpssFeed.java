package io.github.gumwoo.defenseloop.collector;

import io.github.gumwoo.defenseloop.evidence.VulnerabilityFact;
import io.github.gumwoo.defenseloop.evidence.VulnerabilitySource;
import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.math.BigDecimal;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.GZIPInputStream;
import tools.jackson.databind.node.ObjectNode;

/** FIRST EPSS 일일 CSV(gzip). 대상 CVE의 확률만 저장한다. 백분위를 저장하지 않는 이유는 docs/design/vulnerability-collector.md에 있다. */
final class EpssFeed implements CatalogFeed {

    static final URI FEED = URI.create("https://epss.empiricalsecurity.com/epss_scores-current.csv.gz");

    private static final int MAX_UNPACKED_BYTES = 64 * 1024 * 1024;
    private static final Pattern HEADER =
            Pattern.compile("#model_version:([\\w.-]{1,40}),score_date:([0-9T:.Z+-]{1,40})");
    private static final String COLUMNS = "cve,epss,percentile";
    /** 작은 값은 4e-05처럼 적혀 온다. 지수를 두 자리로 막는다. 막지 않으면 숫자 하나가 거대한 문자열이 된다. */
    private static final String NUMBER = "[0-9](?:\\.[0-9]{1,20})?(?:e-[0-9]{1,2})?";

    private static final Pattern ROW = Pattern.compile("(" + Json.CVE_ID + "),(" + NUMBER + ")," + NUMBER);

    private final SourceClient http;
    private final URI feed;
    private final int maxUnpackedBytes;

    EpssFeed(SourceClient http, URI feed) {
        this(http, feed, MAX_UNPACKED_BYTES);
    }

    EpssFeed(SourceClient http, URI feed, int maxUnpackedBytes) {
        this.http = http;
        this.feed = feed;
        this.maxUnpackedBytes = maxUnpackedBytes;
    }

    @Override
    public VulnerabilitySource source() {
        return VulnerabilitySource.EPSS;
    }

    @Override
    public Catalog fetch(Set<String> tracked) {
        byte[] csv = unpack(http.get(feed));
        try (BufferedReader lines =
                new BufferedReader(new InputStreamReader(new ByteArrayInputStream(csv), StandardCharsets.UTF_8))) {
            return read(lines, tracked);
        } catch (IOException e) {
            throw new SourceException("CSV를 읽지 못함");
        }
    }

    private byte[] unpack(byte[] packed) {
        byte[] csv;
        try (GZIPInputStream unpacked = new GZIPInputStream(new ByteArrayInputStream(packed))) {
            csv = unpacked.readNBytes(maxUnpackedBytes + 1);
        } catch (IOException e) {
            throw new SourceException("gzip이 아니거나 잘림");
        }
        if (csv.length > maxUnpackedBytes) {
            throw new SourceException("압축을 푼 크기가 " + maxUnpackedBytes + "바이트보다 큼");
        }
        return csv;
    }

    private Catalog read(BufferedReader lines, Set<String> tracked) throws IOException {
        String first = lines.readLine();
        Matcher header = HEADER.matcher(first == null ? "" : first);
        if (!header.matches() || !COLUMNS.equals(lines.readLine())) {
            throw new SourceException("EPSS CSV의 머리글이 아님");
        }
        String modelVersion = header.group(1);
        Instant scoredAt = Json.time(header.group(2), "score_date");
        // current 주소의 내용은 매일 바뀐다. 다시 찾을 수 있게 날짜별 파일의 주소를 남긴다.
        String sourceRef = feed.resolve(
                        "epss_scores-" + scoredAt.atOffset(ZoneOffset.UTC).toLocalDate() + ".csv.gz")
                .toString();

        List<VulnerabilityFact> facts = new ArrayList<>();
        List<String> failures = new ArrayList<>();
        Set<String> scored = new HashSet<>();
        int rows = 0;
        String line;
        while ((line = lines.readLine()) != null) {
            rows++;
            Matcher row = ROW.matcher(line);
            BigDecimal probability = row.matches() ? new BigDecimal(row.group(2)) : null;
            if (probability == null || probability.compareTo(BigDecimal.ONE) > 0) {
                failures.add((rows + 2) + "번째 줄의 형식이 틀림");
            } else if (tracked.contains(row.group(1))) {
                if (scored.add(row.group(1))) {
                    facts.add(fact(row.group(1), probability, modelVersion, sourceRef, scoredAt));
                } else {
                    failures.add(row.group(1) + "가 두 번 나옴");
                }
            }
        }
        if (rows == 0) {
            throw new SourceException("점수가 한 건도 없음");
        }
        if (failures.isEmpty()) {
            for (String cveId : tracked) {
                if (!scored.contains(cveId)) {
                    facts.add(fact(cveId, null, modelVersion, sourceRef, scoredAt));
                }
            }
        }
        return new Catalog(scoredAt, rows, facts, failures);
    }

    /** @param probability 앞으로 30일 안에 악용 활동이 관측될 확률. 점수가 없으면 null이고 0과 다르다 */
    private static VulnerabilityFact fact(
            String cveId, BigDecimal probability, String modelVersion, String sourceRef, Instant scoredAt) {
        ObjectNode content =
                Json.object().put("cveId", cveId).put("epss", probability).put("modelVersion", modelVersion);
        return new VulnerabilityFact(cveId, sourceRef, scoredAt, Json.write(content));
    }
}
