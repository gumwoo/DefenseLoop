package io.github.gumwoo.defenseloop.evidence;

import java.time.Instant;
import java.util.UUID;

/**
 * 근거로 붙일 연결 시험의 결과 하나.
 *
 * @param runId 시험 실행의 ID({@code connectivity_run.id})
 * @param checkName 그 실행 안의 시험 이름
 * @param content 근거의 내용
 */
public record ConnectivityFact(UUID runId, String checkName, String content, Instant testedAt) {}
