/** Kubernetes API 서버에 붙는 클라이언트. 정책을 바꾸는 쪽(execution)과 로그를 읽는 쪽(waflog)이 서로 다른 토큰으로 쓴다. */
@ApplicationModule(allowedDependencies = {})
package io.github.gumwoo.defenseloop.kubernetes;

import org.springframework.modulith.ApplicationModule;
