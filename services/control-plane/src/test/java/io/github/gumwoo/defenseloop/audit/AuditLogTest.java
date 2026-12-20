package io.github.gumwoo.defenseloop.audit;

import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.gumwoo.defenseloop.TestcontainersConfiguration;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.transaction.IllegalTransactionStateException;

@Import(TestcontainersConfiguration.class)
@SpringBootTest
class AuditLogTest {

    @Autowired
    AuditLog audit;

    @Test
    void recordOutsideATransactionIsRejected() {
        AuditEntry entry = new AuditEntry("system:test", "TEST", "asset", "asset-x", null, null, null);

        assertThatThrownBy(() -> audit.record(entry)).isInstanceOf(IllegalTransactionStateException.class);
    }
}
