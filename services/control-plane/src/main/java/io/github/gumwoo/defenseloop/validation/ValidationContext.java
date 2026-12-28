package io.github.gumwoo.defenseloop.validation;

import java.util.Objects;
import java.util.Set;

/**
 * 분석 결과를 대조할 control-plane 쪽 값. 모델 출력에서 온 값은 넣지 않는다.
 *
 * @param incidentId 검증하는 사건
 * @param providedEvidenceIds 이 사건 분석에 제공한 근거(incident_evidence)
 * @param collectedSources 탐지가 모은 근거가 나온 곳(evidence.source). 분석하면서 찾아 붙인 문서는 뺀다
 * @param registeredAssetIds 등록된 자산(asset)
 * @param target 대응을 적용할 자산(incident.target_asset_id). 정해지지 않았으면 null. 등록된 자산이 아니면 예외를 던진다
 * @param logUnclear 사건의 WAF 로그만으로 판단할 수 없는지(분류하지 않은 규칙에 걸렸거나 읽을 수 없는 로그가 있음). 참이면 대응을 거절한다
 */
public record ValidationContext(
        String incidentId,
        Set<String> providedEvidenceIds,
        Set<String> collectedSources,
        Set<String> registeredAssetIds,
        TargetAsset target,
        boolean logUnclear) {

    public ValidationContext {
        Objects.requireNonNull(incidentId, "incidentId");
        providedEvidenceIds = Set.copyOf(providedEvidenceIds);
        collectedSources = Set.copyOf(collectedSources);
        registeredAssetIds = Set.copyOf(registeredAssetIds);
        if (target != null && !registeredAssetIds.contains(target.id())) {
            throw new IllegalArgumentException("target asset is not registered: " + target.id());
        }
    }

    /** 대응을 적용할 자산과 그 종류(asset.kind). */
    public record TargetAsset(String id, String kind) {

        public TargetAsset {
            Objects.requireNonNull(id, "id");
            Objects.requireNonNull(kind, "kind");
        }
    }
}
