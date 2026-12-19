package io.github.gumwoo.defenseloop.incident;

import static io.github.gumwoo.defenseloop.incident.IncidentState.*;
import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;

class IncidentStateTest {

    private static final Path DOC = Path.of("../../docs/design/incident-state-machine.md");
    private static final Pattern TABLE_ROW = Pattern.compile("^\\|\\s*`([A-Z_]+)`\\s*\\|\\s*`([A-Z_]+)`\\s*\\|");
    private static final Pattern DIAGRAM_EDGE = Pattern.compile("^\\s*([A-Z_]+) --> ([A-Z_]+)\\s*$");

    @Test
    void documentTableAndDiagramMatchCode() throws IOException {
        List<String> lines = Files.readAllLines(DOC);

        assertThat(edges(lines, TABLE_ROW)).isEqualTo(codeEdges());
        assertThat(edges(lines, DIAGRAM_EDGE)).isEqualTo(codeEdges());
    }

    @Test
    void mainFlowIsAllowed() {
        List<IncidentState> flow =
                List.of(DETECTED, TRIAGED, PROPOSED, VALIDATED, APPROVED, APPLYING, VERIFYING, RESOLVED);

        for (int i = 0; i + 1 < flow.size(); i++) {
            assertThat(flow.get(i).canTransitionTo(flow.get(i + 1)))
                    .as("%s -> %s", flow.get(i), flow.get(i + 1))
                    .isTrue();
        }
    }

    @Test
    void everyStateInProgressCanStopForManualHandling() {
        Set<IncidentState> settled = EnumSet.of(RESOLVED, ROLLED_BACK, MANUAL_REQUIRED);

        for (IncidentState state : EnumSet.complementOf(EnumSet.copyOf(settled))) {
            assertThat(state.canTransitionTo(MANUAL_REQUIRED)).as(state.name()).isTrue();
        }
        assertThat(ROLLED_BACK.nextStates()).isEmpty();
    }

    private static Set<String> codeEdges() {
        return EnumSet.allOf(IncidentState.class).stream()
                .flatMap(from -> from.nextStates().stream().map(to -> from + "->" + to))
                .collect(Collectors.toSet());
    }

    private static Set<String> edges(List<String> lines, Pattern pattern) {
        return lines.stream()
                .map(pattern::matcher)
                .filter(m -> m.find())
                .map(m -> m.group(1) + "->" + m.group(2))
                .collect(Collectors.toSet());
    }
}
