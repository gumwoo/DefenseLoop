/**
 * 대응안이 바꿀 규칙 계산과, 승인된 대응의 적용·재검증·롤백 작업. 작업 완료와 사건 상태 전이를 한 트랜잭션에 묶는다(docs/adr/ADR-001-response-module.md).
 *
 * <p>WAF와 네트워크 정책을 바꾸는 코드는 execution에 있고, 이 모듈은 언제 부를지와 결과를 어느 상태로 옮길지를 맡는다. analysis는 이 모듈에 의존할 수 없다.
 */
@ApplicationModule(
        allowedDependencies = {
            "jobs",
            "incident",
            "execution",
            "validation",
            "audit",
            "evidence",
            "waflog",
            "connectivity"
        })
package io.github.gumwoo.defenseloop.response;

import org.springframework.modulith.ApplicationModule;
