package io.github.gumwoo.defenseloop.waflog;

/**
 * 로그 한 묶음을 넣은 결과.
 *
 * @param stored 새로 저장한 이벤트 수
 * @param duplicates 이미 있어 건너뛴 이벤트 수
 * @param skipped 이벤트가 아닌 줄 수(빈 줄, Coraza 출력에 섞인 다른 로그)
 * @param rejected 이벤트로 보이지만 필요한 값이 없거나 형식이 틀린 줄 수
 */
public record IngestResult(int stored, int duplicates, int skipped, int rejected) {}
