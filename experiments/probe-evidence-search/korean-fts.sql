-- PostgreSQL 기본 기능이 한국어를 어떻게 나누는지 본다. 결과는 results/korean-fts.txt에 있다.
SELECT version();
SELECT count(*) AS korean_configurations FROM pg_ts_config WHERE cfgname ILIKE '%korean%';
SELECT to_tsvector('simple', '정상 요청에도 걸리는 규칙은 차단으로 바꾸지 않는다. 942100은 SQL 주입을 찾는다.');
SELECT q, to_tsvector('simple', '정상 요청에도 걸리는 규칙은 차단으로 바꾸지 않는다. 942100은 SQL 주입을 찾는다.')
              @@ plainto_tsquery('simple', q) AS found
FROM (VALUES ('정상 요청'), ('규칙'), ('차단'), ('주입'), ('942100'), ('SQL')) AS asked (q);
CREATE EXTENSION pg_trgm;
SELECT similarity('규칙은', '규칙'), word_similarity('규칙', '걸리는 규칙은 차단으로');
