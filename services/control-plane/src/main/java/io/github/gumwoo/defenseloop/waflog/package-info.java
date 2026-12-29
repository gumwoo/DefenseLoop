/**
 * WAF 로그(Coraza 감사 로그, AWS WAF 로그)를 같은 내부 이벤트로 정규화해 저장한다. 로그는 WAF마다 정해진 곳에서 직접 가져온다.
 *
 * <p>로그에 담긴 요청 값(경로, 쿼리, 헤더)은 공격자가 쓴 문자열이다. 이 모듈은 그 값을 해석하지 않고 정해진 필드로만 옮긴다.
 * 토큰만 풀어서 계정 번호의 해시로 바꾼다({@link io.github.gumwoo.defenseloop.waflog.AccountTokens}). 원문을 남기지 않으려는 것이다.
 */
@ApplicationModule(allowedDependencies = {"aws", "kubernetes"})
package io.github.gumwoo.defenseloop.waflog;

import org.springframework.modulith.ApplicationModule;
