package io.github.gumwoo.defenseloop.incident;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import java.security.Principal;
import java.util.UUID;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

/** 대응안 승인과 반려. 부를 수 있는 역할은 auth 모듈의 접근 규칙이 정한다. 감사 로그의 actor는 로그인한 계정이다. */
@RestController
@ConditionalOnProperty(name = "defenseloop.role", havingValue = "control-plane", matchIfMissing = true)
class ResponsePlanController {

    /** @param reason 감사 로그에 남는다. PostgreSQL TEXT는 NUL을 담지 못한다. */
    record DecisionRequest(
            @NotBlank @Size(max = 1000) @Pattern(regexp = "[^\\x00]*")
            String reason) {}

    private final ResponsePlans plans;

    ResponsePlanController(ResponsePlans plans) {
        this.plans = plans;
    }

    // JSON만 받는다. 다른 사이트의 폼이 이 요청을 보내지 못하게 한다(JSON이면 브라우저가 preflight를 먼저 보낸다).
    @PostMapping(path = "/api/response-plans/{id}/approve", consumes = MediaType.APPLICATION_JSON_VALUE)
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void approve(@PathVariable UUID id, @Valid @RequestBody DecisionRequest body, Principal user) {
        respond(plans.approve(id, actor(user), body.reason()));
    }

    @PostMapping(path = "/api/response-plans/{id}/reject", consumes = MediaType.APPLICATION_JSON_VALUE)
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void reject(@PathVariable UUID id, @Valid @RequestBody DecisionRequest body, Principal user) {
        respond(plans.reject(id, actor(user), body.reason()));
    }

    static String actor(Principal user) {
        return "user:" + user.getName();
    }

    private static void respond(ResponsePlans.Decision decision) {
        switch (decision) {
            case APPLIED -> {}
            case NOT_FOUND -> throw new ResponseStatusException(HttpStatus.NOT_FOUND);
            case CONFLICT -> throw new ResponseStatusException(HttpStatus.CONFLICT);
        }
    }
}
