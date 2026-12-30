\echo == waf_event
SELECT occurred_at, ingested_at, http_method, path, response_status, lookup_client, dense_rank() OVER (ORDER BY lookup_value_sha256) AS value_no, account_hmac IS NULL AS hmac_cleared, matched_rules
FROM waf_event WHERE lookup_api = 'address-list' AND occurred_at >= '2026-12-29 18:46+00' ORDER BY id;
\echo == lookup_minute
SELECT client, minute, count(DISTINCT value_sha256) AS values, sum(request_count) AS requests FROM lookup_minute WHERE api = 'address-list' GROUP BY client, minute ORDER BY minute;
\echo == lookup_incident_client
SELECT c.* FROM lookup_incident_client c JOIN incident i ON i.id = c.incident_id WHERE i.dedup_key = 'lookup:CORAZA_AUDIT_JSON:address-list:1';
\echo == incident
SELECT i.id, i.title, i.state, i.created_at, i.state_changed_at, r.analyzer, (SELECT count(*) FROM model_call m WHERE m.incident_id = i.id) AS model_calls
FROM incident i JOIN analysis_result r ON r.id = i.analysis_result_id WHERE i.dedup_key = 'lookup:CORAZA_AUDIT_JSON:address-list:1';
\echo == evidence
SELECT e.content FROM evidence e JOIN incident_evidence ie ON ie.evidence_id = e.id JOIN incident i ON i.id = ie.incident_id WHERE i.dedup_key = 'lookup:CORAZA_AUDIT_JSON:address-list:1';
\echo == audit_log
SELECT a.occurred_at, a.actor, a.from_state, a.to_state, a.reason
FROM audit_log a JOIN incident i ON i.id::text = a.subject_id::text WHERE i.dedup_key = 'lookup:CORAZA_AUDIT_JSON:address-list:1' ORDER BY a.id;
\echo == incidents created since the first request
SELECT count(*) FROM incident WHERE created_at >= '2026-12-29 18:46+00';
\echo == rows with a token or an account hash left
SELECT (SELECT count(*) FROM waf_event e WHERE to_jsonb(e)::text ~ 'eyJ|Bearer ') AS event_token, (SELECT count(*) FROM evidence e WHERE to_jsonb(e)::text ~ 'eyJ|Bearer ') AS evidence_token, (SELECT count(*) FROM waf_event WHERE account_hmac IS NOT NULL) AS event_account_hmac;
\echo == seconds
SELECT round(extract(epoch FROM i.created_at - c.exceeded_at), 1) AS request_to_incident, round(extract(epoch FROM i.state_changed_at - i.created_at), 1) AS incident_to_person
FROM incident i JOIN lookup_incident_client c ON c.incident_id = i.id WHERE i.dedup_key = 'lookup:CORAZA_AUDIT_JSON:address-list:1';
