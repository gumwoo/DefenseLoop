package io.github.gumwoo.defenseloop.incident;

import io.github.gumwoo.defenseloop.incident.IncidentViews.IncidentDetail;
import io.github.gumwoo.defenseloop.incident.IncidentViews.IncidentList;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

/** 콘솔의 사건 목록과 상세. 부를 수 있는 역할은 auth 모듈의 접근 규칙이 정한다(GET은 두 역할 모두). */
@RestController
class IncidentController {

    private final IncidentQueries queries;

    IncidentController(IncidentQueries queries) {
        this.queries = queries;
    }

    @GetMapping("/api/incidents")
    IncidentList list() {
        return queries.list();
    }

    @GetMapping("/api/incidents/{id}")
    IncidentDetail detail(@PathVariable UUID id) {
        return queries.detail(id).orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND));
    }
}
