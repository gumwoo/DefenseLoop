package io.github.gumwoo.defenseloop.incident;

import io.github.gumwoo.defenseloop.incident.IncidentViews.IncidentDetail;
import io.github.gumwoo.defenseloop.incident.IncidentViews.IncidentList;
import io.github.gumwoo.defenseloop.incident.ResponsePlanController.DecisionRequest;
import jakarta.validation.Valid;
import java.security.Principal;
import java.util.UUID;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

/** 콘솔의 사건 목록과 상세, 사람이 사건 닫기. 부를 수 있는 역할은 auth 모듈의 접근 규칙이 정한다(GET은 두 역할 모두). */
@RestController
@ConditionalOnProperty(name = "defenseloop.role", havingValue = "control-plane", matchIfMissing = true)
class IncidentController {

    private final IncidentQueries queries;
    private final IncidentTransitions transitions;

    IncidentController(IncidentQueries queries, IncidentTransitions transitions) {
        this.queries = queries;
        this.transitions = transitions;
    }

    @GetMapping("/api/incidents")
    IncidentList list() {
        return queries.list();
    }

    @GetMapping("/api/incidents/{id}")
    IncidentDetail detail(@PathVariable UUID id) {
        return queries.detail(id).orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND));
    }

    // JSON만 받는 이유는 승인·반려와 같다(ResponsePlanController).
    @PostMapping(path = "/api/incidents/{id}/close", consumes = MediaType.APPLICATION_JSON_VALUE)
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void close(@PathVariable UUID id, @Valid @RequestBody DecisionRequest body, Principal user) {
        IncidentTransitions.Result result = transitions.transition(
                id,
                IncidentState.MANUAL_REQUIRED,
                IncidentState.RESOLVED,
                ResponsePlanController.actor(user),
                body.reason());
        switch (result) {
            case APPLIED -> {}
            case NOT_FOUND -> throw new ResponseStatusException(HttpStatus.NOT_FOUND);
            case STALE, TARGET_BUSY -> throw new ResponseStatusException(HttpStatus.CONFLICT);
        }
    }
}
