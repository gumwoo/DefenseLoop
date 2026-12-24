package io.github.gumwoo.defenseloop;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.jdbc.autoconfigure.JdbcConnectionDetails;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.jdbc.datasource.SingleConnectionDataSource;

/** 앱의 쿼리를 역할의 계정으로 돌리는 테스트. 하위 클래스가 connection-init-sql로 SET ROLE을 준다. */
public abstract class RoleAccountTest {

    private final String account;

    private SingleConnectionDataSource owner;

    /** 준비하고 살펴보는 것은 테이블을 소유한 계정으로 한다. */
    protected JdbcClient jdbc;

    protected RoleAccountTest(String account) {
        this.account = account;
    }

    @Autowired
    void connectAsOwner(JdbcConnectionDetails database) {
        owner = new SingleConnectionDataSource(
                database.getJdbcUrl(), database.getUsername(), database.getPassword(), true);
        jdbc = JdbcClient.create(owner);
    }

    @AfterEach
    void disconnect() {
        owner.destroy();
    }

    /** 이것이 아니면 나머지 시험이 권한을 보지 않고 통과한다. */
    @Test
    void appHasOnlyTheRightsOfItsRole(@Autowired JdbcClient app) {
        assertThat(app.sql("SELECT current_user").query(String.class).single()).isEqualTo(account);
    }
}
