package io.github.gumwoo.defenseloop.jobs;

import java.util.UUID;

/**
 * 청구한 워커가 작업을 끝낼 때 내미는 표. 작업 ID, 청구한 워커, 시도 번호가 모두 같아야 완료가 반영된다(펜싱).
 *
 * @param attempt 청구할 때 1씩 오르는 시도 번호. 1부터 시작한다.
 */
public record JobLease(UUID jobId, String owner, int attempt) {

    public JobLease {
        if (jobId == null) {
            throw new IllegalArgumentException("jobId is required");
        }
        if (owner == null || owner.isBlank()) {
            throw new IllegalArgumentException("owner is required");
        }
        if (attempt < 1) {
            throw new IllegalArgumentException("attempt must be at least 1: " + attempt);
        }
    }
}
