package io.github.gumwoo.defenseloop;

import java.util.List;
import java.util.UUID;
import javax.sql.DataSource;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.jdbc.datasource.SingleConnectionDataSource;
import org.testcontainers.postgresql.PostgreSQLContainer;
import org.testcontainers.utility.DockerImageName;

/** 배포할 때처럼 소유 계정으로 스키마를 올리고, 역할마다 따로 붙을 수 있게 한 DB. */
final class RoleDatabase implements AutoCloseable {

    /** 배포에서는 저장소 밖에서 준다. 여기서는 돌릴 때마다 새로 만든다. */
    static final String PASSWORD = UUID.randomUUID().toString();

    private final PostgreSQLContainer postgres = new PostgreSQLContainer(
            DockerImageName.parse("pgvector/pgvector:pg17").asCompatibleSubstituteFor("postgres"));

    private SingleConnectionDataSource owner;

    static RoleDatabase start() {
        RoleDatabase database = new RoleDatabase();
        database.postgres.start();
        MigrateDatabase.main(new String[] {
            "--spring.datasource.url=" + database.url(),
            "--spring.datasource.username=" + database.postgres.getUsername(),
            "--spring.datasource.password=" + database.postgres.getPassword()
        });
        database.owner = new SingleConnectionDataSource(
                database.url(), database.postgres.getUsername(), database.postgres.getPassword(), true);
        return database;
    }

    /** 마이그레이션은 계정만 만들고 로그인은 막아 둔다. */
    RoleDatabase allowLogin() {
        for (String account : accounts()) {
            owner().sql("ALTER ROLE " + account + " LOGIN PASSWORD '" + PASSWORD + "'")
                    .update();
        }
        return this;
    }

    List<String> accounts() {
        return owner().sql("SELECT rolname FROM pg_roles WHERE rolname LIKE 'defenseloop\\_%' ORDER BY rolname")
                .query(String.class)
                .list();
    }

    String url() {
        return postgres.getJdbcUrl();
    }

    String ownerName() {
        return postgres.getUsername();
    }

    String ownerPassword() {
        return postgres.getPassword();
    }

    JdbcClient owner() {
        return JdbcClient.create(owner);
    }

    DataSource ownerDataSource(String url) {
        return new DriverManagerDataSource(url, postgres.getUsername(), postgres.getPassword());
    }

    JdbcClient as(String account) {
        return JdbcClient.create(new DriverManagerDataSource(url(), account, PASSWORD));
    }

    @Override
    public void close() {
        owner.destroy();
        postgres.stop();
    }
}
