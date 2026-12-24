package io.github.gumwoo.defenseloop.analysis;

import io.github.gumwoo.defenseloop.analysis.AgentClient.Answered;
import io.github.gumwoo.defenseloop.analysis.AgentClient.NoAnswer;
import io.github.gumwoo.defenseloop.analysis.AgentClient.Reply;
import io.github.gumwoo.defenseloop.contract.AnalysisResponse;
import io.github.gumwoo.defenseloop.jobs.ClaimedJob;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;

/** 분석 에이전트를 부른 기록(model_call). 시도마다 한 줄이다. */
final class ModelCalls {

    private final JdbcClient jdbc;

    ModelCalls(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    /** @param analysisResultId 이 답으로 만든 분석 결과. 답이 없거나 받지 않았으면 null */
    void record(ClaimedJob job, Reply reply, UUID analysisResultId) {
        AnalysisResponse answer = reply instanceof Answered answered ? answered.response() : new AnalysisResponse();
        NoAnswer none = reply instanceof NoAnswer noAnswer ? noAnswer : null;
        jdbc.sql("""
                        INSERT INTO model_call
                            (job_id, attempt, incident_id, outcome, reason, analysis_result_id, model, prompt_version,
                             knowledge_snapshot, finish_reason, prompt_tokens, completion_tokens, seconds)
                        VALUES (:jobId, :attempt, :incidentId, :outcome, :reason, :analysisResultId, :model, :promptVersion,
                                :knowledgeSnapshot, :finishReason, :promptTokens, :completionTokens, :seconds)
                        """)
                .param("jobId", job.lease().jobId())
                .param("attempt", job.lease().attempt())
                .param("incidentId", job.incidentId())
                .param("outcome", none == null ? "ANSWERED" : none.refused() ? "REFUSED" : "NO_ANSWER")
                .param("reason", none == null ? null : none.reason())
                .param("analysisResultId", analysisResultId)
                .param("model", answer.getModel())
                .param("promptVersion", answer.getPromptVersion())
                .param("knowledgeSnapshot", answer.getKnowledgeSnapshot())
                .param("finishReason", answer.getFinishReason())
                .param("promptTokens", answer.getPromptTokens())
                .param("completionTokens", answer.getCompletionTokens())
                .param("seconds", answer.getSeconds())
                .update();
    }
}
