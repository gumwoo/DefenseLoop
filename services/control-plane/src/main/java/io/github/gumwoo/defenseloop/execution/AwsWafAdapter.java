package io.github.gumwoo.defenseloop.execution;

import io.github.gumwoo.defenseloop.aws.AwsApiException;
import io.github.gumwoo.defenseloop.aws.AwsJsonApi;
import java.net.InetAddress;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.Supplier;
import org.springframework.web.client.RestClient;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

/**
 * AWS WAF의 Web ACL 하나. 사양은 GetWebACL이 돌려준 JSON에서 UpdateWebACL이 받지 않는 값만 뺀 것이다.
 *
 * <p>UpdateWebACL은 설정 전체를 바꾼다. 보내지 않은 설정은 지워지므로, 모르는 필드가 있어도 읽은 그대로 다시 보낸다.
 */
public final class AwsWafAdapter implements WafAdapter {

    private static final String SCOPE = "REGIONAL"; // ALB에 붙이는 Web ACL

    /** GetWebACL의 응답에만 있는 필드. */
    private static final Set<String> READ_ONLY = Set.of(
            "ARN",
            "Id",
            "Name",
            "Capacity",
            "LabelNamespace",
            "ManagedByFirewallManager",
            "PreProcessFirewallManagerRuleGroups",
            "PostProcessFirewallManagerRuleGroups",
            "RetrofittedByFirewallManager");

    private static final JsonMapper JSON = JsonMapper.builder().build();

    private final String assetId;
    private final AwsJsonApi wafv2;
    private final String webAclName;
    private final String webAclId;
    private final URI entryUrl;
    private final List<URI> probeUrls;
    private final Resolver resolver;
    private final RestClient probe = PolicyProbe.client();

    /** 이름이 가리키는 주소를 모두 찾는다. */
    interface Resolver {
        InetAddress[] resolve(String host) throws UnknownHostException;
    }

    /**
     * @param assetId 이 WAF의 자산 ID
     * @param entryUrl Web ACL이 붙은 ALB 주소
     * @param probeUrls 표지 요청을 보낼 주소. 비어 있으면 entryUrl의 이름이 가리키는 주소를 모두 찾는다
     */
    public AwsWafAdapter(
            String assetId, AwsJsonApi wafv2, String webAclName, String webAclId, URI entryUrl, List<URI> probeUrls) {
        this(assetId, wafv2, webAclName, webAclId, entryUrl, probeUrls, InetAddress::getAllByName);
    }

    AwsWafAdapter(
            String assetId,
            AwsJsonApi wafv2,
            String webAclName,
            String webAclId,
            URI entryUrl,
            List<URI> probeUrls,
            Resolver resolver) {
        this.assetId = assetId;
        this.wafv2 = wafv2;
        this.webAclName = webAclName;
        this.webAclId = webAclId;
        this.entryUrl = entryUrl;
        this.probeUrls = List.copyOf(probeUrls);
        this.resolver = resolver;
    }

    @Override
    public String assetId() {
        return assetId;
    }

    @Override
    public URI entryUrl() {
        return entryUrl;
    }

    @Override
    public PolicySnapshot read() {
        JsonNode response = wafv2.call("GetWebACL", Map.of("Name", webAclName, "Scope", SCOPE, "Id", webAclId));
        ObjectNode spec = response.path("WebACL").asObject();
        spec.remove(READ_ONLY);
        return new PolicySnapshot(spec.toString(), response.path("LockToken").asString(""));
    }

    @Override
    public Optional<Set<String>> blockedRules(PolicySnapshot policy) {
        return AwsWafPolicy.parse(policy.spec()).map(AwsWafPolicy::blockedRules);
    }

    @Override
    public boolean canChange(PolicySnapshot policy, String ruleId) {
        return AwsWafPolicy.parse(policy.spec())
                .filter(current -> current.lists(ruleId))
                .isPresent();
    }

    @Override
    public Preview preview(PolicySnapshot base, RuleActionChange change) {
        return Preview.of(obstacle(base, change), () -> changed(base, change));
    }

    @Override
    public ChangeResult apply(PolicySnapshot base, RuleActionChange change) {
        return obstacle(base, change)
                .<ChangeResult>map(ChangeResult.NotApplicable::new)
                .orElseGet(() -> unlessRefused(() -> write(changed(base, change), base.lockToken())));
    }

    private static Optional<String> obstacle(PolicySnapshot base, RuleActionChange change) {
        Optional<AwsWafPolicy> current = AwsWafPolicy.parse(base.spec());
        if (current.isEmpty()) {
            return Optional.of("규칙의 동작을 알 수 없는 설정이 정책에 있음");
        }
        return change.ruleIds().stream().allMatch(current.get()::lists)
                ? Optional.empty()
                : Optional.of("동작을 바꿀 수 없는 규칙 이름이 있음");
    }

    private static String changed(PolicySnapshot base, RuleActionChange change) {
        return AwsWafPolicy.parse(base.spec()).orElseThrow().with(change);
    }

    /** 바꾼 정책은 WAF의 위치마다 따로 켜진다. 주소가 가리키는 모든 곳(ALB는 가용 영역마다 하나 이상)이 새 정책으로 답해야 켜진 것으로 본다. */
    @Override
    public Propagation verify(PolicySnapshot applied) {
        if (!read().sha256().equals(applied.sha256())) {
            return Propagation.CHANGED;
        }
        String marker = AwsWafPolicy.parse(applied.spec()).orElseThrow().marker();
        return nodes().stream().allMatch(node -> PolicyProbe.matches(probe, node, marker))
                ? Propagation.ACTIVE
                : Propagation.PENDING;
    }

    @Override
    public ChangeResult rollback(PolicySnapshot applied, PolicySnapshot before) {
        return unlessRefused(() -> {
            PolicySnapshot current = read();
            return Rollback.decide(current, applied, before, () -> write(before.spec(), current.lockToken()));
        });
    }

    private ChangeResult write(String spec, String lockToken) {
        ObjectNode request = JSON.readTree(spec).asObject();
        if (request.path("Description").asString("").isEmpty()) {
            request.remove("Description"); // 설명이 없으면 빈 문자열로 읽히는데, 쓸 때는 1자 이상이어야 한다.
        }
        request.put("Name", webAclName).put("Scope", SCOPE).put("Id", webAclId).put("LockToken", lockToken);
        JsonNode response = wafv2.call("UpdateWebACL", request);
        return new ChangeResult.Applied(
                new PolicySnapshot(spec, response.path("NextLockToken").asString("")));
    }

    /** AWS가 거절했으면(4xx) 읽기든 쓰기든 정책은 바뀌지 않았다. 그 밖의 실패는 결과를 모르므로 예외로 둔다. */
    private static ChangeResult unlessRefused(Supplier<ChangeResult> change) {
        try {
            return change.get();
        } catch (AwsApiException e) {
            if (e.code().equals("WAFOptimisticLockException")) {
                return new ChangeResult.Conflict();
            }
            if (e.rejected()) { // 관리형 규칙 그룹의 버전 만료, 권한 부족, 한도 초과 등
                return new ChangeResult.NotApplicable("AWS가 요청을 거절함(" + e.code() + ")");
            }
            throw e;
        }
    }

    /** 이름이 가리키는 주소마다 하나씩. 이름으로 물으면 그 가운데 한 곳만 답한다. */
    private List<URI> nodes() {
        if (!probeUrls.isEmpty()) {
            return probeUrls;
        }
        try {
            List<URI> nodes = new ArrayList<>();
            for (InetAddress address : resolver.resolve(entryUrl.getHost())) {
                nodes.add(new URI(
                        entryUrl.getScheme(), null, address.getHostAddress(), entryUrl.getPort(), "/", null, null));
            }
            return nodes;
        } catch (UnknownHostException | URISyntaxException e) {
            throw new IllegalStateException("WAF address does not resolve", e);
        }
    }
}
