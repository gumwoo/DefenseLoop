package io.github.gumwoo.defenseloop.incident;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import java.util.Set;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.util.Assert;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

/**
 * 대응안 승인과 반려.
 *
 * <p>아직 로그인이 없다. 그래서 승인자 ID를 설정했을 때만 켜지고(지금은 local 프로필에만 있다), 감사 로그의 actor는 요청이 아니라 그 설정에서 온다.
 */
@RestController
@ConditionalOnProperty(ResponsePlanController.OPERATOR_ID)
class ResponsePlanController {

    static final String OPERATOR_ID = "defenseloop.approval.operator-id";
    private static final Set<String> LOCAL_HOSTS = Set.of("localhost", "127.0.0.1");

    /** @param reason 감사 로그에 남는다. PostgreSQL TEXT는 NUL을 담지 못한다. */
    record DecisionRequest(
            @NotBlank @Size(max = 1000) @Pattern(regexp = "[^\\x00]*")
            String reason) {}

    private final ResponsePlans plans;
    private final String operatorId;

    ResponsePlanController(ResponsePlans plans, @Value("${" + OPERATOR_ID + "}") String operatorId) {
        Assert.hasText(operatorId, OPERATOR_ID + " must not be blank");
        this.plans = plans;
        this.operatorId = operatorId;
    }

    // JSON만 받는다. 다른 사이트의 폼이 이 요청을 보내지 못하게 한다(JSON이면 브라우저가 preflight를 먼저 보낸다).
    @PostMapping(path = "/api/response-plans/{id}/approve", consumes = MediaType.APPLICATION_JSON_VALUE)
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void approve(@PathVariable UUID id, @Valid @RequestBody DecisionRequest body, HttpServletRequest request) {
        requireLocalHost(request);
        respond(plans.approve(id, operatorId, body.reason()));
    }

    @PostMapping(path = "/api/response-plans/{id}/reject", consumes = MediaType.APPLICATION_JSON_VALUE)
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void reject(@PathVariable UUID id, @Valid @RequestBody DecisionRequest body, HttpServletRequest request) {
        requireLocalHost(request);
        respond(plans.reject(id, operatorId, body.reason()));
    }

    /** 자기 도메인을 127.0.0.1로 돌려 같은 출처인 척하는 웹 페이지(DNS rebinding)를 막는다. 브라우저는 Host를 바꿔 보내지 못한다. */
    private static void requireLocalHost(HttpServletRequest request) {
        if (!LOCAL_HOSTS.contains(request.getServerName())) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN);
        }
    }

    private static void respond(ResponsePlans.Decision decision) {
        switch (decision) {
            case APPLIED -> {}
            case NOT_FOUND -> throw new ResponseStatusException(HttpStatus.NOT_FOUND);
            case CONFLICT -> throw new ResponseStatusException(HttpStatus.CONFLICT);
        }
    }
}
