package io.github.gumwoo.defenseloop.waflog;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.List;

/**
 * 테스트 자원의 WAF 로그.
 *
 * <ul>
 *   <li>{@code coraza-audit.log}: coraza-crs 이미지(local 오버레이와 같은 태그)를 {@code CORAZA_AUDIT_ENGINE=On},
 *       {@code CORAZA_AUDIT_LOG_PARTS=ABFHKZ}로 띄우고 Juice Shop 앞에서 받은 표준 출력. 시작 메시지 2줄, Caddy 로그 1줄, 감사 로그 6줄
 *   <li>{@code coraza-audit-without-part-k.log}: 같은 이미지를 기본값(RelevantOnly, 부분 K 없음)으로 띄웠을 때의 차단 기록 1줄
 *   <li>{@code aws-waf.log}: 합성. AWS WAF 개발자 안내서의 로그 필드 구조와 예시를 따르고, 이 저장소의 시험 ID와 AWS 예시 계정(111122223333)을 넣었다.
 *       속도 기반 규칙은 문서 예시처럼 {@code terminatingRuleId}가 규칙 이름과 같다(필드 설명은 ID와 같다고 한다). 실제 AWS 로그로는 3단계에서 확인한다
 * </ul>
 */
final class Fixtures {

    private Fixtures() {}

    static List<String> lines(String name) {
        return text(name).lines().toList();
    }

    static String text(String name) {
        try (InputStream in = Fixtures.class.getResourceAsStream("/waflog/" + name)) {
            if (in == null) {
                throw new IllegalArgumentException("no fixture " + name);
            }
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }
}
