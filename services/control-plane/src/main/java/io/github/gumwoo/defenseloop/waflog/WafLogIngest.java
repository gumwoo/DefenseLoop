package io.github.gumwoo.defenseloop.waflog;

import java.io.BufferedReader;
import java.io.IOException;
import java.util.Objects;
import java.util.Optional;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

/** 줄 단위 WAF 로그를 읽어 {@link WafEvent}로 저장한다. */
@Service
public class WafLogIngest {

    private static final Logger log = LoggerFactory.getLogger(WafLogIngest.class);

    private final CorazaAuditLogParser coraza;
    private final AwsWafLogParser aws;
    private final WafEventStore store;

    WafLogIngest(WafEventStore store) {
        this.coraza = new CorazaAuditLogParser();
        this.aws = new AwsWafLogParser();
        this.store = store;
    }

    /**
     * 로그를 끝까지 읽어 이벤트로 저장한다.
     *
     * <p>같은 이벤트(source, sourceEventId)를 다시 넣으면 건너뛴다. 줄마다 따로 커밋하므로 중간에 실패하면 같은 입력을 처음부터 다시 넣으면 된다. 형식이 틀린 줄은
     * 건너뛰고 WARN에 줄 번호와 이유만 남긴다. 로그 값은 남기지 않는다(공격자가 쓴 문자열이다).
     */
    public IngestResult ingest(WafLogFormat format, BufferedReader lines) throws IOException {
        Objects.requireNonNull(format, "format");
        int stored = 0;
        int duplicates = 0;
        int skipped = 0;
        int rejected = 0;
        int lineNumber = 0;
        String line;
        while ((line = lines.readLine()) != null) {
            lineNumber++;
            Optional<WafEvent> event;
            try {
                event = parse(format, line);
            } catch (WafLogParseException e) {
                rejected++;
                log.warn("rejected {} log line {}: {}", format, lineNumber, e.getMessage());
                continue;
            }
            if (event.isEmpty()) {
                skipped++;
            } else if (store.insert(event.get())) {
                stored++;
            } else {
                duplicates++;
            }
        }
        return new IngestResult(stored, duplicates, skipped, rejected);
    }

    private Optional<WafEvent> parse(WafLogFormat format, String line) {
        return switch (format) {
            case CORAZA_AUDIT_JSON -> coraza.parse(line);
            case AWS_WAF -> aws.parse(line);
        };
    }
}
