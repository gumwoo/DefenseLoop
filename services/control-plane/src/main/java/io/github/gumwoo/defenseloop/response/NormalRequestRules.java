package io.github.gumwoo.defenseloop.response;

import io.github.gumwoo.defenseloop.execution.WafAdapter;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import org.springframework.core.io.Resource;
import org.springframework.stereotype.Component;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * 정상 요청에 걸린 적이 있는 규칙과, 시험 공격마다 걸린 규칙. 요청 세트를 보내 잰 결과를 저장소에 둔 파일(policies/)에서 읽는다.
 *
 * <p>WAF 로그에서 직접 고르지 않는다. 로그에서 정상 요청을 가리키는 것은 시험 ID 헤더뿐인데, 이 헤더는 누구나 보낼 수 있다(docs/adr/ADR-002).
 */
@Component
class NormalRequestRules {

    private static final JsonMapper JSON = JsonMapper.builder().build();

    /** @param attacks 시험 공격마다 걸린 규칙. 모든 규칙이 관측일 때 잰 것이라 걸린 규칙이 모두 있다 */
    private record Measured(Set<String> normal, List<Set<String>> attacks) {}

    private final Map<String, Measured> measuredByAsset;

    /** 기준이 없는 WAF가 있으면 시작하지 않는다. 비어 있는 것으로 보면 정상 요청에 걸리는 규칙까지 차단으로 바꾸거나, 공격이 풀려나는 것을 모르고 관측으로 내리게 된다. */
    NormalRequestRules(ResponseConfiguration.Properties properties, List<WafAdapter> wafs) {
        measuredByAsset = wafs.stream()
                .map(WafAdapter::assetId)
                .collect(Collectors.toUnmodifiableMap(
                        assetId -> assetId,
                        assetId -> read(assetId, properties.normalRequestRules().get(assetId))));
    }

    Set<String> of(String assetId) {
        return measuredByAsset.get(assetId).normal();
    }

    List<Set<String>> ofAttacks(String assetId) {
        return measuredByAsset.get(assetId).attacks();
    }

    private static Measured read(String assetId, Resource file) {
        if (file == null) {
            throw new IllegalStateException("defenseloop.response.normal-request-rules has no file for " + assetId);
        }
        try (InputStream in = file.getInputStream()) {
            JsonNode measured = JSON.readTree(in);
            JsonNode rules = measured.path("rules");
            if (!rules.isObject()) {
                throw new IllegalStateException("no rules in " + file);
            }
            JsonNode attacks = measured.path("attacks");
            if (!attacks.isObject()) {
                throw new IllegalStateException("no attacks in " + file);
            }
            return new Measured(
                    Set.copyOf(rules.propertyNames()),
                    attacks.valueStream()
                            .map(attack -> attack.valueStream()
                                    .map(JsonNode::asString)
                                    .collect(Collectors.toUnmodifiableSet()))
                            .toList());
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }
}
