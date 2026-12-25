package io.github.gumwoo.defenseloop;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.sql.SQLException;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import javax.sql.DataSource;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.beans.factory.support.StaticListableBeanFactory;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.jdbc.datasource.SingleConnectionDataSource;

/** 역할별 DB 계정으로 직접 붙어, 허용하지 않은 일을 DB가 거절하는지 본다(V15, docs/design/process-roles.md). */
class DatabaseRolesTest {

    private static RoleDatabase database;

    private static JdbcClient owner;

    @BeforeAll
    static void migrate() {
        database = RoleDatabase.start();
        owner = database.owner();
        assertThat(accounts()).hasSize(6);
        assertThat(owner.sql("""
                        SELECT rolname FROM pg_roles WHERE rolname LIKE 'defenseloop\\_%'
                          AND (rolcanlogin OR rolsuper OR rolcreaterole OR rolcreatedb OR rolbypassrls)
                        """).query(String.class).list())
                .as("마이그레이션은 로그인도 관리 권한도 주지 않는다")
                .isEmpty();
        database.allowLogin();
        owner.sql("""
                INSERT INTO evidence (id, source, source_ref, content, content_sha256, collected_at)
                SELECT 'ev-' || source, source, 'ref', 'x', encode(sha256('x'), 'hex'), now()
                FROM unnest(ARRAY ['WAF_LOG', 'CONNECTIVITY', 'KNOWLEDGE', 'KEV', 'NVD']) AS source
                """).update();
        owner.sql("INSERT INTO audit_log (actor, action, subject_type, subject_id) VALUES ('a', 'b', 'c', 'd')")
                .update();
    }

    @AfterAll
    static void stop() {
        database.close();
    }

    static List<String> accounts() {
        return database.accounts();
    }

    @ParameterizedTest
    @MethodSource("accounts")
    void nobodyChangesTheAuditLog(String account) {
        for (String change : List.of(
                "UPDATE audit_log SET actor = 'x'",
                "DELETE FROM audit_log",
                "TRUNCATE audit_log",
                "ALTER TABLE audit_log DISABLE TRIGGER ALL",
                "DROP TABLE audit_log")) {
            assertRefused(account, change);
        }
    }

    /** actor는 앱이 적은 값이라 꾸밀 수 있다. 어느 계정이 썼는지는 DB가 적는다. */
    @Test
    void auditLogTellsWhichAccountWroteIt() {
        database.as("defenseloop_log_collector").sql("""
                        INSERT INTO audit_log (actor, action, subject_type, subject_id)
                        VALUES ('user:operator', 'PLAN_APPROVED', 'response_plan', 'forged')
                        """).update();
        assertThat(owner.sql("SELECT db_account FROM audit_log WHERE subject_id = 'forged'")
                        .query(String.class)
                        .single())
                .isEqualTo("defenseloop_log_collector");
    }

    /** 권한을 더하거나 빼면 여기서 드러난다. 열마다 준 권한은 열 이름까지 본다. */
    @Test
    void accountsHaveExactlyTheseRights() {
        List<String> rights = owner.sql("""
                SELECT replace(grantee, 'defenseloop_', '') || ' ' || privilege_type || ' ' || table_name ||
                       CASE WHEN whole THEN '' ELSE '(' || columns || ')' END
                FROM (SELECT grantee, privilege_type, table_name, string_agg(column_name, ',' ORDER BY column_name) AS columns,
                             count(*) = (SELECT count(*) FROM information_schema.columns c
                                         WHERE c.table_schema = 'public' AND c.table_name = p.table_name) AS whole
                      FROM information_schema.column_privileges p
                      WHERE table_schema = 'public' AND (grantee LIKE 'defenseloop\\_%' OR grantee = 'PUBLIC')
                      GROUP BY grantee, privilege_type, table_name) AS granted
                ORDER BY 1
                """).query(String.class).list();
        assertThat(rights).containsExactlyInAnyOrder("""
                agent SELECT evidence
                agent SELECT knowledge_chunk
                control_plane INSERT analysis_result
                control_plane INSERT audit_log(action,actor,from_state,reason,subject_id,subject_type,to_state)
                control_plane INSERT incident_evidence
                control_plane INSERT job
                control_plane INSERT model_call
                control_plane SELECT analysis_result
                control_plane SELECT asset(id,kind,name)
                control_plane SELECT audit_log
                control_plane SELECT event_publication
                control_plane SELECT evidence
                control_plane SELECT flyway_schema_history
                control_plane SELECT incident
                control_plane SELECT incident_evidence
                control_plane SELECT job
                control_plane SELECT policy_change
                control_plane UPDATE incident(analysis_result_id,state,state_changed_at,updated_at)
                control_plane UPDATE job(attempt,last_error,lease_expires_at,lease_owner,state,updated_at)
                knowledge_indexer INSERT evidence
                knowledge_indexer INSERT knowledge_chunk
                knowledge_indexer SELECT evidence
                knowledge_indexer SELECT knowledge_chunk
                knowledge_indexer UPDATE knowledge_chunk(document_version,embedding,embedding_model,indexed_at,keys,keywords,retired_at)
                log_collector INSERT audit_log(action,actor,from_state,reason,subject_id,subject_type,to_state)
                log_collector INSERT connectivity_check
                log_collector INSERT connectivity_run
                log_collector INSERT evidence
                log_collector INSERT incident
                log_collector INSERT incident_evidence
                log_collector INSERT network_incident
                log_collector INSERT waf_event(action,client_ip,http_method,labels,matched_data,matched_rules,occurred_at,path,query,rate_based_rules,source,source_event_id,terminating_group_rule_id,terminating_rule_id,terminating_rule_type,test_id,web_acl_id)
                log_collector INSERT waf_incident
                log_collector INSERT waf_log_read
                log_collector SELECT asset(id)
                log_collector SELECT event_publication
                log_collector SELECT evidence
                log_collector SELECT flyway_schema_history
                log_collector SELECT incident
                log_collector SELECT network_incident
                log_collector SELECT replay_request(test_id)
                log_collector SELECT waf_event
                log_collector SELECT waf_incident
                log_collector SELECT waf_log_read
                log_collector UPDATE incident(state,state_changed_at,updated_at)
                log_collector UPDATE waf_event(grouped_at,incident_id)
                log_collector UPDATE waf_incident(attached_count,request_count)
                log_collector UPDATE waf_log_read(read_until,started_at)
                vulnerability_collector INSERT collection_run
                vulnerability_collector INSERT cve_observation
                vulnerability_collector INSERT evidence
                vulnerability_collector SELECT collection_run
                vulnerability_collector SELECT cve_observation
                vulnerability_collector SELECT event_publication
                vulnerability_collector SELECT evidence
                vulnerability_collector SELECT flyway_schema_history
                vulnerability_collector UPDATE collection_run(added,changed,error,failed,finished_at,outcome,outdated,published_at,record_count,unchanged)
                vulnerability_collector UPDATE cve_observation(confirmed_at,observed_until)
                waf_executor INSERT analysis_result
                waf_executor INSERT audit_log(action,actor,from_state,reason,subject_id,subject_type,to_state)
                waf_executor INSERT job
                waf_executor INSERT policy_change
                waf_executor INSERT policy_revision
                waf_executor INSERT policy_write_intent
                waf_executor INSERT replay
                waf_executor INSERT replay_request
                waf_executor INSERT waf_event(action,client_ip,http_method,labels,matched_data,matched_rules,occurred_at,path,query,rate_based_rules,source,source_event_id,terminating_group_rule_id,terminating_rule_id,terminating_rule_type,test_id,web_acl_id)
                waf_executor SELECT analysis_result
                waf_executor SELECT event_publication
                waf_executor SELECT evidence
                waf_executor SELECT flyway_schema_history
                waf_executor SELECT incident
                waf_executor SELECT incident_evidence
                waf_executor SELECT job
                waf_executor SELECT policy_change
                waf_executor SELECT policy_revision
                waf_executor SELECT policy_write_intent
                waf_executor SELECT replay
                waf_executor SELECT replay_request
                waf_executor SELECT waf_event
                waf_executor UPDATE incident(analysis_result_id,state,state_changed_at,updated_at)
                waf_executor UPDATE job(attempt,last_error,lease_expires_at,lease_owner,state,updated_at)
                waf_executor UPDATE replay_request(duration_ms,status)
                """.split("\n"));
        assertThat(owner.sql("""
                        SELECT pg_get_userbyid(granted.grantee) || ' ' || granted.privilege_type || ' ' || relname
                        FROM pg_class, aclexplode(relacl) AS granted
                        WHERE relnamespace = 'public'::regnamespace AND granted.grantee <> relowner
                          AND granted.privilege_type NOT IN ('SELECT', 'INSERT', 'UPDATE')
                        """).query(String.class).list()).isEmpty();
    }

    /** 표 권한 말고 다른 길로 권한을 얻지 못한다. */
    @ParameterizedTest
    @MethodSource("accounts")
    void hasNoOtherPower(String account) {
        assertRefused(account, "CREATE TABLE mine (id INT)");
        assertRefused(account, "CREATE SCHEMA mine");
        assertThat(owner.sql("SELECT count(*) FROM pg_auth_members WHERE member = ?::regrole")
                        .param(account)
                        .query(Integer.class)
                        .single())
                .as("다른 계정의 권한을 물려받지 않는다")
                .isZero();
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', textBlock = """
            defenseloop_control_plane | INSERT INTO policy_revision DEFAULT VALUES
            defenseloop_control_plane | INSERT INTO policy_change DEFAULT VALUES
            defenseloop_control_plane | SELECT * FROM policy_write_intent
            defenseloop_control_plane | INSERT INTO waf_event DEFAULT VALUES
            defenseloop_control_plane | UPDATE analysis_result SET raw = ''
            defenseloop_control_plane | SELECT external_ref FROM asset
            defenseloop_control_plane | INSERT INTO audit_log (occurred_at) VALUES (now())
            defenseloop_control_plane | INSERT INTO audit_log (db_account) VALUES ('defenseloop_waf_executor')
            defenseloop_log_collector | INSERT INTO job DEFAULT VALUES
            defenseloop_log_collector | SELECT * FROM job
            defenseloop_log_collector | UPDATE incident SET analysis_result_id = NULL
            defenseloop_log_collector | SELECT * FROM audit_log
            defenseloop_log_collector | INSERT INTO audit_log (id) OVERRIDING SYSTEM VALUE VALUES (1000)
            defenseloop_log_collector | INSERT INTO waf_event (id) OVERRIDING SYSTEM VALUE VALUES (1000)
            defenseloop_waf_executor | INSERT INTO waf_event (id) OVERRIDING SYSTEM VALUE VALUES (1000)
            defenseloop_log_collector | INSERT INTO policy_change DEFAULT VALUES
            defenseloop_log_collector | UPDATE connectivity_check SET result = 'BLOCKED'
            defenseloop_log_collector | DELETE FROM network_incident
            defenseloop_waf_executor | INSERT INTO incident DEFAULT VALUES
            defenseloop_waf_executor | INSERT INTO evidence DEFAULT VALUES
            defenseloop_waf_executor | UPDATE policy_revision SET spec = '{}'
            defenseloop_waf_executor | UPDATE incident SET target_asset_id = NULL
            defenseloop_waf_executor | SELECT * FROM knowledge_chunk
            defenseloop_agent | SELECT * FROM incident
            defenseloop_agent | SELECT * FROM waf_event
            defenseloop_agent | SELECT * FROM audit_log
            defenseloop_agent | INSERT INTO evidence DEFAULT VALUES
            defenseloop_agent | UPDATE knowledge_chunk SET document = ''
            defenseloop_agent | INSERT INTO audit_log DEFAULT VALUES
            defenseloop_knowledge_indexer | SELECT * FROM incident
            defenseloop_knowledge_indexer | DELETE FROM knowledge_chunk
            defenseloop_knowledge_indexer | UPDATE knowledge_chunk SET document = ''
            defenseloop_vulnerability_collector | SELECT * FROM incident
            defenseloop_vulnerability_collector | INSERT INTO knowledge_chunk DEFAULT VALUES
            """)
    void refuses(String account, String sql) {
        assertRefused(account, sql);
    }

    @ParameterizedTest
    @CsvSource({
        "defenseloop_agent, KNOWLEDGE",
        "defenseloop_knowledge_indexer, KNOWLEDGE",
        "defenseloop_waf_executor, WAF_LOG",
        "defenseloop_log_collector, 'CONNECTIVITY,WAF_LOG'",
        "defenseloop_vulnerability_collector, 'KEV,NVD'",
        "defenseloop_control_plane, 'CONNECTIVITY,KEV,KNOWLEDGE,NVD,WAF_LOG'"
    })
    void seesOnlyItsKindOfEvidence(String account, String sources) {
        assertThat(database.as(account)
                        .sql("SELECT DISTINCT source FROM evidence ORDER BY source")
                        .query(String.class)
                        .list())
                .containsExactly(sources.split(","));
    }

    /** 다른 종류라고 적은 근거도, 다른 종류가 쓸 ID를 먼저 차지하는 근거도 넣지 못한다. */
    @ParameterizedTest
    @CsvSource({
        "defenseloop_knowledge_indexer, WAF_LOG, ev-waf-1",
        "defenseloop_knowledge_indexer, KNOWLEDGE, ev-waf-1",
        "defenseloop_log_collector, KNOWLEDGE, ev-doc-1",
        "defenseloop_log_collector, WAF_LOG, ev-doc-1",
        "defenseloop_log_collector, WAF_LOG, ev-net-1",
        "defenseloop_log_collector, CONNECTIVITY, ev-waf-1",
        "defenseloop_knowledge_indexer, CONNECTIVITY, ev-net-1",
        "defenseloop_vulnerability_collector, KEV, ev-net-1",
        "defenseloop_vulnerability_collector, KNOWLEDGE, ev-doc-1",
        "defenseloop_vulnerability_collector, KEV, ev-waf-1",
        "defenseloop_vulnerability_collector, KEV, ev-nvd-1"
    })
    void cannotForgeAnotherKindOfEvidence(String account, String source, String id) {
        assertRefused(account, """
                INSERT INTO evidence (id, source, source_ref, content, content_sha256, collected_at)
                VALUES ('%s', '%s', 'ref', 'x', encode(sha256('x'), 'hex'), now())
                """.formatted(id, source));
    }

    /** 역할의 계정은 스키마를 올리지 못한다. 올라와 있으면 읽기만으로 확인하고, 아니면 기다리다 시작하지 않는다. */
    @Test
    void roleOnlyChecksTheSchema() {
        checkSchema(database.url(), "defenseloop_waf_executor", Duration.ZERO);

        String empty = newDatabase("empty");
        assertThatThrownBy(() -> checkSchema(empty, "defenseloop_waf_executor", Duration.ZERO))
                .hasMessage("database schema is older than this application");
    }

    @Test
    void roleWaitsUntilTheSchemaIsReady() throws Exception {
        owner.sql("""
                CREATE TABLE last_version AS
                SELECT * FROM flyway_schema_history ORDER BY installed_rank DESC LIMIT 1
                """).update();
        owner.sql("DELETE FROM flyway_schema_history WHERE version = (SELECT version FROM last_version)")
                .update();
        CompletableFuture<Void> check = CompletableFuture.runAsync(
                () -> checkSchema(database.url(), "defenseloop_waf_executor", Duration.ofSeconds(30)));
        try {
            assertThatThrownBy(() -> check.get(1500, TimeUnit.MILLISECONDS)).isInstanceOf(TimeoutException.class);
        } finally {
            owner.sql("INSERT INTO flyway_schema_history SELECT * FROM last_version")
                    .update();
            owner.sql("DROP TABLE last_version").update();
        }
        check.get(10, TimeUnit.SECONDS);
    }

    /** 소유 계정으로 붙으면 권한이 하나도 걸리지 않는다. 다른 역할의 계정도 받지 않는다. */
    @Test
    void roleDoesNotStartWithAnotherAccount() throws SQLException {
        DataSource asOwner = database.ownerDataSource(database.url());
        assertThatThrownBy(() -> checkSchema(asOwner, Duration.ZERO))
                .hasMessageStartingWith("waf-executor must not use");
        assertThatThrownBy(() -> checkSchema(database.url(), "defenseloop_log_collector", Duration.ZERO))
                .hasMessage("waf-executor must not use the database account defenseloop_log_collector");

        SingleConnectionDataSource pretending = new SingleConnectionDataSource(asOwner.getConnection(), true);
        JdbcClient.create(pretending).sql("SET ROLE defenseloop_waf_executor").update();
        assertThatThrownBy(() -> checkSchema(pretending, Duration.ZERO))
                .hasMessageStartingWith("waf-executor must not use");
        pretending.destroy();
    }

    /** 같은 이름의 계정이 이미 더 큰 권한을 갖고 있으면 그대로 쓰지 않는다. 그렇지 않은 계정은 그대로 쓴다. */
    @Test
    void migrationRefusesAnAccountThatAlreadyHasMoreRights() {
        DataSource another = database.ownerDataSource(newDatabase("another"));
        Flyway.configure().dataSource(another).target("14").load().migrate();
        Flyway latest = Flyway.configure().dataSource(another).load();
        JdbcClient jdbc = JdbcClient.create(another);
        Map.of(
                        "ALTER ROLE defenseloop_agent BYPASSRLS", "ALTER ROLE defenseloop_agent NOBYPASSRLS",
                        "ALTER ROLE defenseloop_agent CREATEROLE", "ALTER ROLE defenseloop_agent NOCREATEROLE",
                        "GRANT defenseloop_waf_executor TO defenseloop_agent",
                                "REVOKE defenseloop_waf_executor FROM defenseloop_agent",
                        "GRANT DELETE ON audit_log TO defenseloop_agent",
                                "REVOKE DELETE ON audit_log FROM defenseloop_agent")
                .forEach((more, undo) -> {
                    jdbc.sql(more).update();
                    try {
                        assertThatThrownBy(latest::migrate)
                                .as(more)
                                .hasMessageContaining("defenseloop_agent already exists with more rights");
                    } finally {
                        jdbc.sql(undo).update();
                    }
                });
        latest.migrate();
    }

    private static String newDatabase(String name) {
        owner.sql("CREATE DATABASE " + name).update();
        return database.url().replaceFirst("/[^/?]+(\\?|$)", "/" + name + "$1");
    }

    private static void checkSchema(String url, String account, Duration wait) {
        checkSchema(new DriverManagerDataSource(url, account, RoleDatabase.PASSWORD), wait);
    }

    /** waf-executor로 뜰 때 하는 확인. */
    private static void checkSchema(DataSource source, Duration wait) {
        StaticListableBeanFactory beans = new StaticListableBeanFactory(Map.of("dataSource", source));
        RoleConfiguration.schemaCheck(beans.getBeanProvider(DataSource.class), "waf-executor", wait)
                .migrate(Flyway.configure().dataSource(source).load());
    }

    /** 42501(insufficient_privilege)만 거절로 본다. 제약이나 트리거에 걸린 것은 권한이 막은 것이 아니다. */
    private static void assertRefused(String account, String sql) {
        assertThatThrownBy(() -> database.as(account).sql(sql).update())
                .as("%s: %s", account, sql)
                .rootCause()
                .isInstanceOfSatisfying(
                        SQLException.class,
                        refused -> assertThat(refused.getSQLState()).isEqualTo("42501"));
    }
}
