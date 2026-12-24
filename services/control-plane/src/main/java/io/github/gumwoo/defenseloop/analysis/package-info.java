/** 규칙으로 하는 분석, 분석 에이전트 호출과 LLM 출력 수신. LLM 출력은 신뢰하지 않는 입력이며, 이 모듈은 실행 모듈에 의존할 수 없다. */
@ApplicationModule(allowedDependencies = {"incident", "evidence", "validation", "jobs", "contract"})
package io.github.gumwoo.defenseloop.analysis;

import org.springframework.modulith.ApplicationModule;
