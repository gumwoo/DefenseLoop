package io.github.gumwoo.defenseloop.jobs;

import java.time.Instant;
import java.util.UUID;

/**
 * 청구한 작업.
 *
 * @param incidentId 사건과 관계없는 작업이면 null
 * @param payload JSON 문자열. jsonb로 저장되므로 키 순서와 공백은 넣을 때와 다를 수 있고, 중복 키는 마지막 값만 남는다.
 * @param leaseExpiresAt DB 시계 기준 lease 만료 시각
 */
public record ClaimedJob(JobLease lease, String kind, UUID incidentId, String payload, Instant leaseExpiresAt) {}
