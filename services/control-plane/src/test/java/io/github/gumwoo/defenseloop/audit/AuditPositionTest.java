package io.github.gumwoo.defenseloop.audit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullSource;
import org.junit.jupiter.params.provider.ValueSource;

class AuditPositionTest {

    @Test
    void formatAndParseRoundTrip() {
        AuditPosition position = new AuditPosition(812, 45);

        assertThat(position.format()).isEqualTo("812-45");
        assertThat(AuditPosition.parse("812-45")).isEqualTo(position);
        assertThat(AuditPosition.parse("9223372036854775807-0")).isEqualTo(new AuditPosition(Long.MAX_VALUE, 0));
    }

    @ParameterizedTest
    @NullSource
    @ValueSource(
            strings = {
                "",
                "1",
                "1-",
                "-1",
                "a-1",
                "1-2-3",
                "+1-2",
                " 1-2",
                "1-2 ",
                "9223372036854775808-0",
                "12345678901234567890-1"
            })
    void malformedPositionsAreRejected(String value) {
        assertThatThrownBy(() -> AuditPosition.parse(value)).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void negativeNumbersAreRejected() {
        assertThatThrownBy(() -> new AuditPosition(-1, 0)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new AuditPosition(0, -1)).isInstanceOf(IllegalArgumentException.class);
    }
}
