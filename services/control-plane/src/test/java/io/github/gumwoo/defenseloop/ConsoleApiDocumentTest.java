package io.github.gumwoo.defenseloop;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.springdoc.core.utils.SpringDocUtils;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Import;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.test.web.servlet.MockMvc;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

/**
 * 콘솔 API 문서(OpenAPI)가 지금 코드와 같은지 본다. 콘솔의 TypeScript 타입은 이 문서에서 만든다(just gen-console).
 *
 * <p>환경 변수 DEFENSELOOP_WRITE_OPENAPI=true면 비교하지 않고 문서를 다시 쓴다(just gen-api). 접근 규칙은 auth 모듈 테스트가 보므로 여기서는 끈다.
 */
@Import(TestcontainersConfiguration.class)
@SpringBootTest(properties = "springdoc.api-docs.enabled=true")
@AutoConfigureMockMvc(addFilters = false)
class ConsoleApiDocumentTest {

    private static final Path DOCUMENT = Path.of("../../apps/console/src/generated/openapi.json");
    private static final JsonMapper JSON = new JsonMapper();

    static {
        // 핸들러가 인자로 받는 CSRF 토큰은 요청 값이 아니다. 빼지 않으면 GET /api/session에 필수 query 파라미터로 적힌다.
        SpringDocUtils.getConfig().addRequestWrapperToIgnore(CsrfToken.class);
    }

    @Autowired
    MockMvc mvc;

    @Test
    void theConsoleTypesComeFromTheCurrentApi() throws Exception {
        String body =
                mvc.perform(get("/v3/api-docs")).andReturn().getResponse().getContentAsString(StandardCharsets.UTF_8);
        ObjectNode document = JSON.readTree(body).asObject();
        // 테스트 서버 주소다. 콘솔은 같은 출처로 부른다.
        document.remove("servers");
        // Jackson은 운영체제의 줄바꿈(Windows는 CRLF)으로 쓴다. 저장소 파일은 LF로 둔다.
        String expected = JSON.writerWithDefaultPrettyPrinter()
                        .writeValueAsString(document)
                        .replace("\r\n", "\n") + "\n";

        if ("true".equals(System.getenv("DEFENSELOOP_WRITE_OPENAPI"))) {
            Files.writeString(DOCUMENT, expected);
            return;
        }
        assertThat(Files.exists(DOCUMENT)).as("just gen-api로 만든다").isTrue();
        assertThat(Files.readString(DOCUMENT).replace("\r\n", "\n"))
                .as("API가 바뀌었다. just gen-api 결과를 커밋한다")
                .isEqualTo(expected);
    }
}
