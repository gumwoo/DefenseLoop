\echo == waf_event
SELECT occurred_at, ingested_at, http_method, path, lookup_api, lookup_client, left(lookup_value_sha256::text, 12) AS value, matched_rules
FROM waf_event WHERE query LIKE '%lookup-check-%' ORDER BY id;
\echo == lookup_incident_client
SELECT c.* FROM lookup_incident_client c JOIN incident i ON i.id = c.incident_id WHERE i.dedup_key = 'lookup:CORAZA_AUDIT_JSON:security-question:1';
\echo == incident
SELECT i.id, i.title, i.state, i.created_at, i.state_changed_at, r.analyzer, (SELECT count(*) FROM model_call m WHERE to_jsonb(m)::text LIKE '%' || i.id || '%') AS model_calls
FROM incident i JOIN analysis_result r ON r.id = i.analysis_result_id WHERE i.dedup_key = 'lookup:CORAZA_AUDIT_JSON:security-question:1';
\echo == audit_log
SELECT a.occurred_at, a.actor, a.db_account, a.from_state, a.to_state, a.reason
FROM audit_log a JOIN incident i ON i.id::text = a.subject_id::text WHERE i.dedup_key = 'lookup:CORAZA_AUDIT_JSON:security-question:1' ORDER BY a.id;
\echo == seconds
SELECT round(extract(epoch FROM i.created_at - c.exceeded_at), 1) AS request_to_incident, round(extract(epoch FROM i.state_changed_at - i.created_at), 1) AS incident_to_person
FROM incident i JOIN lookup_incident_client c ON c.incident_id = i.id WHERE i.dedup_key = 'lookup:CORAZA_AUDIT_JSON:security-question:1';
