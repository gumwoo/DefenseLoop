package io.github.gumwoo.defenseloop.connectivity;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

/**
 * 매트릭스 전체를 한 번 시험한 결과.
 *
 * @param startedAt DB의 시각. 사건이 끝난 시각과 견준다
 * @param checks 매트릭스의 통신마다 하나. 이름 순서다
 */
public record ConnectivityRun(UUID id, String matrixSha256, Instant startedAt, Instant finishedAt, List<Check> checks) {

    public enum Result {
        OPEN,
        BLOCKED,
        /** 연결 거절처럼 정책이 막은 것인지 알 수 없는 것. 프로브가 답하지 않은 것도 여기다. */
        UNKNOWN
    }

    /**
     * @param allowed 매트릭스가 허용한 통신인지
     * @param attempts 연결할 때마다 어떻게 끝났는지. 프로브의 답을 받지 못했으면 비어 있다
     */
    public record Check(
            String name,
            String source,
            String destination,
            int port,
            boolean allowed,
            Result result,
            List<String> attempts) {

        /** 막혀 있어야 하는데 열려 있다. */
        public boolean violation() {
            return !allowed && result == Result.OPEN;
        }
    }
}
