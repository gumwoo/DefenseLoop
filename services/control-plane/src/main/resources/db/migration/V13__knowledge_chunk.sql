-- 근거 문서의 검색 색인(docs/design/evidence-search.md). 문서 조각의 원문은 evidence에 있고 여기에는 찾는 데 쓰는 값만 둔다.
-- evidence는 고치거나 지우지 못한다. 문서가 바뀌면 새 근거를 넣고 옛 조각은 retired_at만 적는다. 이미 인용한 근거는 남는다.
CREATE EXTENSION IF NOT EXISTS vector;

CREATE TABLE knowledge_chunk
(
    evidence_id      TEXT PRIMARY KEY REFERENCES evidence (id),
    document         TEXT         NOT NULL, -- 문서 이름. 예: crs-rules
    name             TEXT         NOT NULL, -- 조각의 제목. CRS 규칙은 규칙 번호다.
    document_version TEXT         NOT NULL, -- 이 조각이 들어 있던 마지막 문서 버전
    keys             TEXT[]       NOT NULL, -- 정확히 찾을 키. 예: rule:942100, route:POST /rest/user/login
    keywords         TSVECTOR     NOT NULL, -- agent가 나눈 낱말. PostgreSQL의 언어 설정을 쓰지 않는다.
    embedding        VECTOR(1024) NOT NULL,
    embedding_model  TEXT         NOT NULL, -- 임베딩 서버가 답한 모델 이름. 모델이 다른 벡터끼리는 비교할 수 없다.
    indexed_at       TIMESTAMPTZ  NOT NULL DEFAULT now(),
    retired_at       TIMESTAMPTZ -- 문서에서 빠지거나 바뀐 때. 비어 있는 조각만 찾는다.
);

-- 조각이 수백 개라 벡터와 낱말은 색인 없이 모두 비교한다. 같은 자리의 조각이 둘 이상 살아 있지 않게만 막는다.
CREATE UNIQUE INDEX knowledge_chunk_active_idx ON knowledge_chunk (document, name) WHERE retired_at IS NULL;
