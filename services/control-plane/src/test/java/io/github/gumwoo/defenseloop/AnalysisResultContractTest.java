package io.github.gumwoo.defenseloop;

import static org.assertj.core.api.Assertions.assertThat;

import com.networknt.schema.InputFormat;
import com.networknt.schema.Schema;
import com.networknt.schema.SchemaRegistry;
import com.networknt.schema.dialect.Dialects;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.stream.Stream;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

class AnalysisResultContractTest {

    private static final Path CONTRACTS = Path.of("../../contracts");
    private static final Schema SCHEMA = loadSchema();

    @ParameterizedTest
    @MethodSource("examples")
    void examplesMatchTheirExpectedValidity(Path example) throws IOException {
        var errors = SCHEMA.validate(Files.readString(example), InputFormat.JSON);
        boolean expectedValid = !example.getFileName().toString().contains(".invalid.");

        assertThat(errors.isEmpty()).as("%s: %s", example.getFileName(), errors).isEqualTo(expectedValid);
    }

    static Stream<Path> examples() throws IOException {
        return Files.list(CONTRACTS.resolve("examples"))
                .filter(path -> path.getFileName().toString().startsWith("analysis-result."))
                .sorted();
    }

    private static Schema loadSchema() {
        try {
            String schema = Files.readString(CONTRACTS.resolve("analysis-result.schema.json"));
            return SchemaRegistry.withDialect(Dialects.getDraft202012()).getSchema(schema, InputFormat.JSON);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }
}
