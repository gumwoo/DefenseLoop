package io.github.gumwoo.defenseloop.detection;

import java.time.Duration;
import java.util.List;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;
import org.springframework.util.Assert;

/**
 * 대량 조회를 셀 API와 기준값(policies/lookup-endpoints.yaml). 잘못 적으면 아무것도 세지 않는 채로 조용히 뜨므로 시작하지 않게 한다.
 *
 * @param limits 하나만 넘어도 사건으로 만든다. API에 따로 적으면 그것을 쓴다
 */
@ConfigurationProperties(prefix = "defenseloop.detection.lookup", ignoreUnknownFields = false)
record LookupProperties(
        @DefaultValue List<Limit> limits, @DefaultValue List<Endpoint> endpoints) {

    /**
     * @param window 거슬러 보는 시간
     * @param values 이 시간 안에 조회한 서로 다른 값이 이보다 많으면 넘은 것이다
     */
    record Limit(Duration window, int values) {

        Limit {
            // 같은 값을 조회한 요청은 1분마다 처음과 마지막만 읽는다(LookupRequests). 이보다 짧은 시간은 셀 수 없다.
            Assert.isTrue(
                    window != null && window.compareTo(Duration.ofMinutes(1)) >= 0,
                    "defenseloop.detection.lookup.limits: window must be at least 1m");
            Assert.isTrue(values > 0, "defenseloop.detection.lookup.limits: values must be positive");
        }
    }

    /**
     * @param id 사건과 근거에 남는 이름
     * @param method GET이면 HEAD도 센다
     * @param query 조회 값이 든 쿼리 이름. account를 켜면 적지 않는다
     * @param account 쿼리 대신 토큰에 적힌 계정 번호를 센다
     * @param limits 이 API에만 쓰는 기준. 비어 있으면 공통 기준을 쓴다
     */
    record Endpoint(
            String id,
            String method,
            String path,
            String query,
            @DefaultValue("false") boolean account,
            @DefaultValue List<Limit> limits) {

        Endpoint {
            Assert.hasText(id, "defenseloop.detection.lookup.endpoints: id is required");
            Assert.isTrue(
                    method != null && method.matches("[A-Z]+"),
                    "defenseloop.detection.lookup.endpoints: method must be upper case: " + id);
            Assert.isTrue(
                    !method.equals("HEAD"),
                    "defenseloop.detection.lookup.endpoints: method must be GET, which also counts HEAD: " + id);
            Assert.isTrue(
                    path != null && path.matches("/[^?{]*"),
                    "defenseloop.detection.lookup.endpoints: path must start with / and have no query or variable: "
                            + id);
            Assert.isTrue(
                    account == (query == null),
                    "defenseloop.detection.lookup.endpoints: exactly one of query and account is required: " + id);
            Assert.isTrue(
                    account || query.matches("[^\\s\\[\\]&=]+"),
                    "defenseloop.detection.lookup.endpoints: query must be a parameter name without brackets: " + id);
        }
    }

    LookupProperties {
        Assert.notEmpty(limits, "defenseloop.detection.lookup.limits is required");
        Assert.notEmpty(endpoints, "defenseloop.detection.lookup.endpoints is required");
        Assert.isTrue(
                endpoints.stream().map(Endpoint::id).distinct().count() == endpoints.size(),
                "defenseloop.detection.lookup.endpoints: id must be unique");
        // 요청 하나는 API 하나로만 센다. 겹치면 뒤에 적은 것은 한 번도 세지 못한다.
        Assert.isTrue(
                endpoints.stream()
                                .map(it -> it.method() + " " + LookupValues.normalized(it.path()))
                                .distinct()
                                .count()
                        == endpoints.size(),
                "defenseloop.detection.lookup.endpoints: method and path must be unique");
    }

    List<Limit> limits(Endpoint endpoint) {
        return endpoint.limits().isEmpty() ? limits : endpoint.limits();
    }
}
