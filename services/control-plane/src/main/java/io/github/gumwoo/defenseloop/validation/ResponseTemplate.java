package io.github.gumwoo.defenseloop.validation;

import java.util.Objects;
import java.util.Set;

/**
 * 허용된 대응 템플릿 하나.
 *
 * @param id 분석 결과의 templateId가 고르는 값
 * @param targetAssetKinds 이 템플릿을 적용할 수 있는 자산 종류(asset.kind)
 */
public record ResponseTemplate(String id, Set<String> targetAssetKinds) {

    /** 사람 판단이 필요할 때 모델이 고르는 값. 템플릿 ID로 쓸 수 없다. */
    static final String MANUAL_REQUIRED = "MANUAL_REQUIRED";

    /** 대응이 필요 없을 때 모델이 고르는 값. 템플릿 ID로 쓸 수 없다. */
    static final String NO_ACTION = "NO_ACTION";

    public ResponseTemplate {
        Objects.requireNonNull(id, "id");
        if (id.isBlank() || id.equals(MANUAL_REQUIRED) || id.equals(NO_ACTION)) {
            throw new IllegalArgumentException("invalid template id: " + id);
        }
        targetAssetKinds = Set.copyOf(targetAssetKinds);
        if (targetAssetKinds.isEmpty()) {
            throw new IllegalArgumentException("template without target asset kinds: " + id);
        }
    }
}
