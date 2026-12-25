/**
 * 서비스 사이 통신의 기대 결과(매트릭스)를 읽고, 실제로 연결해 본 결과를 견줘 저장한다. 규칙은 docs/design/network-incident.md를 따른다.
 *
 * <p>프로브의 답은 신뢰하지 않는 입력이다. 정해 둔 값만 받고, 열렸는지 막혔는지는 이 모듈이 정한다.
 */
@ApplicationModule(allowedDependencies = {})
package io.github.gumwoo.defenseloop.connectivity;

import org.springframework.modulith.ApplicationModule;
