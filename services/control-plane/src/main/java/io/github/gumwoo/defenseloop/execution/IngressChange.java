package io.github.gumwoo.defenseloop.execution;

import java.util.Set;

/**
 * 한 서비스로 들어오는 NetworkPolicy에서 바꿀 것. 여기 적은 출발지만 남긴다.
 *
 * @param destination 정책이 지키는 서비스
 * @param port 정책이 여는 TCP 포트
 * @param sources 남길 출발지(Pod의 network-role 라벨)
 */
public record IngressChange(String destination, int port, Set<String> sources) {

    public IngressChange {
        sources = Set.copyOf(sources);
        if (sources.isEmpty()) { // 규칙이 없는 정책을 쓰게 된다.
            throw new IllegalArgumentException("남길 출발지가 없다: " + destination);
        }
    }

    /** 고칠 정책의 이름. policies/network-matrix.yaml에 적은 규칙이다. */
    public String policy() {
        return destination + "-ingress";
    }
}
