/**
 * WAF 로그로 사건을 만들고 그 로그를 근거로 붙인다. 규칙은 docs/design/waf-incident.md를 따른다.
 *
 * <p>공격인지 오탐인지는 정하지 않는다. 대응도 고르지 않는다.
 */
@ApplicationModule(allowedDependencies = {"evidence", "incident", "waflog"})
package io.github.gumwoo.defenseloop.detection;

import org.springframework.modulith.ApplicationModule;
