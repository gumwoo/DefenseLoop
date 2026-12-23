-- 누가 쓴 분석 결과인지. 규칙으로 만든 답을 콘솔이 모델 출력으로 보여 주지 않게 한다. 이 열이 생기기 전의 결과는 모두 모델 출력으로 받은 것이다.
ALTER TABLE analysis_result
    ADD COLUMN analyzer TEXT NOT NULL DEFAULT 'MODEL' CHECK (analyzer IN ('MODEL', 'RULES'));
