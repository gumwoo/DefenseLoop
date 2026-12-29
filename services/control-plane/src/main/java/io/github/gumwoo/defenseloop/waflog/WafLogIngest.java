package io.github.gumwoo.defenseloop.waflog;

import java.io.BufferedReader;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.function.UnaryOperator;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Service;

/** 줄 단위 WAF 로그를 읽어 {@link WafEvent}로 저장한다. */
@Service
public class WafLogIngest {

    private static final Logger log = LoggerFactory.getLogger(WafLogIngest.class);

    /** 한 번에 넣는 이벤트 수. AWS 로그 한 페이지(1MB)가 대개 한 번에 들어간다. */
    static final int BATCH = 500;

    private final CorazaAuditLogParser coraza;
    private final AwsWafLogParser aws;
    private final WafEventStore store;

    /** @param accounts WAF 로그를 읽는 역할에만 있다. 이 빈은 로그를 읽지 않는 역할에서도 만들어진다 */
    WafLogIngest(WafEventStore store, ObjectProvider<AccountTokens> accounts) {
        AccountTokens tokens = accounts.getIfAvailable();
        UnaryOperator<String> accountHmac = tokens == null ? authorization -> null : tokens::hmacOrNull;
        this.coraza = new CorazaAuditLogParser(accountHmac);
        this.aws = new AwsWafLogParser(accountHmac);
        this.store = store;
    }

    /**
     * 로그를 끝까지 읽어 이벤트로 저장한다.
     *
     * <p>같은 이벤트(source, sourceEventId)를 다시 넣으면 건너뛴다. {@value #BATCH}건씩 커밋하므로 중간에 실패하면 같은 입력을 처음부터 다시 넣으면 된다. 형식이 틀린 줄은
     * 건너뛰고 WARN에 줄 번호와 이유만 남긴다. 로그 값은 남기지 않는다(공격자가 쓴 문자열이다).
     */
    public IngestResult ingest(WafLogFormat format, BufferedReader lines) throws IOException {
        Objects.requireNonNull(format, "format");
        int stored = 0;
        int events = 0;
        int skipped = 0;
        int rejected = 0;
        int lineNumber = 0;
        List<WafEvent> batch = new ArrayList<>(BATCH);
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
                continue;
            }
            events++;
            batch.add(event.get());
            if (batch.size() == BATCH) {
                stored += store.insert(batch);
                batch.clear();
            }
        }
        stored += store.insert(batch);
        return new IngestResult(stored, events - stored, skipped, rejected);
    }

    private Optional<WafEvent> parse(WafLogFormat format, String line) {
        return switch (format) {
            case CORAZA_AUDIT_JSON -> coraza.parse(line);
            case AWS_WAF -> aws.parse(line);
        };
    }
}
