package io.github.gumwoo.defenseloop.validation;

import java.util.Objects;
import java.util.Set;

/**
 * 분석 결과를 대조할 control-plane 쪽 값. 모델 출력에서 온 값은 넣지 않는다.
 *
 * @param incidentId 검증하는 사건
 * @param providedEvidenceIds 이 사건 분석에 제공한 근거(incident_evidence)
 * @param registeredAssetIds 등록된 자산(asset)
 * @param target 대응을 적용할 자산(incident.target_asset_id). 정해지지 않았으면 null. 등록된 자산이 아니면 예외를 던진다
 */
public record ValidationContext(
        String incidentId, Set<String> providedEvidenceIds, Set<String> registeredAssetIds, TargetAsset target) {

    public ValidationContext {
        Objects.requireNonNull(incidentId, "incidentId");
        providedEvidenceIds = Set.copyOf(providedEvidenceIds);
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
