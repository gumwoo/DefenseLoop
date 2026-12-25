/**
 * WAF 로그나 연결 시험의 결과로 사건을 만들고 그것을 근거로 붙인다. 규칙은 docs/design/waf-incident.md와 docs/design/network-incident.md를 따른다.
 *
 * <p>공격인지 오탐인지는 정하지 않는다. 대응도 고르지 않는다.
 */
@ApplicationModule(allowedDependencies = {"connectivity", "evidence", "incident", "waflog"})
package io.github.gumwoo.defenseloop.detection;

import org.springframework.modulith.ApplicationModule;
