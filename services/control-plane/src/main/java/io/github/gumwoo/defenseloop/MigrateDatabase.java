package io.github.gumwoo.defenseloop;

import org.springframework.boot.WebApplicationType;
import org.springframework.boot.autoconfigure.ImportAutoConfiguration;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.flyway.autoconfigure.FlywayAutoConfiguration;
import org.springframework.boot.jdbc.autoconfigure.DataSourceAutoConfiguration;

/**
 * 스키마만 올리고 끝난다. 테이블 소유 계정으로 control-plane Pod의 초기화 컨테이너에서 돌린다(docs/design/process-roles.md).
 *
 * <p>역할을 나눠 띄운 앱은 스키마를 바꿀 권한이 없어서 따로 둔다. 앱의 다른 빈은 만들지 않는다.
 */
@ImportAutoConfiguration({DataSourceAutoConfiguration.class, FlywayAutoConfiguration.class})
final class MigrateDatabase {

    private MigrateDatabase() {}

    public static void main(String[] args) {
        new SpringApplicationBuilder(MigrateDatabase.class)
                .web(WebApplicationType.NONE)
                .run(args)
                .close();
    }
}
