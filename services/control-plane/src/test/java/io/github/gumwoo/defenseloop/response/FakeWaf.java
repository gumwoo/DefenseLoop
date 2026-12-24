package io.github.gumwoo.defenseloop.response;

import io.github.gumwoo.defenseloop.execution.ChangeResult;
import io.github.gumwoo.defenseloop.execution.PolicySnapshot;
import io.github.gumwoo.defenseloop.execution.Preview;
import io.github.gumwoo.defenseloop.execution.Propagation;
import io.github.gumwoo.defenseloop.execution.RuleActionChange;
import io.github.gumwoo.defenseloop.execution.WafAdapter;
import io.github.gumwoo.defenseloop.waflog.SimulatedWaf;
import java.net.URI;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.Function;
import java.util.function.Supplier;
import java.util.regex.MatchResult;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import org.springframework.transaction.support.TransactionSynchronizationManager;

/** 메모리 안의 WAF. 다음 호출의 결과를 미리 넣어 둘 수 있다. 넣지 않으면 정상으로 동작하고, 정책은 바로 켜진다. */
class FakeWaf implements WafAdapter {

    static final String ASSET = "asset-fake-waf";

    private static final Pattern RULE_ID = Pattern.compile("\\d{6}");

    /** 세트(small-request-set)의 요청마다 걸리는 규칙. */
    private static final Map<String, List<String>> RULES = Map.of(
            "benign-0001", List.of(),
            "benign-0002", List.of("911100"),
            "attack-0001", List.of("941100", "941110"),
            "attack-0002", List.of("942100", "942190", "942270"),
            "attack-0003", List.of("930120"));

    /** 재검증 요청을 받는 서버. 정책은 이 클래스의 것을 따른다. */
    final SimulatedWaf traffic = new SimulatedWaf(this::rulesOf, this::blockedNow);

    /** 쓴 호출만 남긴다. 정책이 바뀌지 않은 호출도 들어간다. */
    final List<String> writes = new ArrayList<>();

    /** 호출이 실제로 바꾼 정책의 사양. */
    final List<String> changed = new ArrayList<>();

    private final Deque<Supplier<ChangeResult>> changes = new ArrayDeque<>();
    private Supplier<Propagation> propagation;
    private Runnable beforeRead;
    private Runnable beforeWrite;
    private Runnable afterWrite;
    private Runnable beforeSend;
    // 요청을 받는 서버의 스레드도 읽는다.
    private volatile Function<String, List<String>> rules;
    private volatile Supplier<Set<String>> blocked;
    private volatile String spec;
    private int version;

    FakeWaf() {
        reset();
    }

    final void reset() {
        writes.clear();
        changed.clear();
        changes.clear();
        propagation = () -> Propagation.ACTIVE;
        beforeRead = () -> {};
        beforeWrite = () -> {};
        afterWrite = () -> {};
        beforeSend = () -> {};
        spec = "{}";
        version = 1;
        rules = RULES::get;
        blocked = () -> blockedRules(current()).orElse(Set.of());
    }

    /** 다음 apply나 rollback이 이 결과를 낸다. 정책은 바뀌지 않는다. */
    void nextChange(Supplier<ChangeResult> result) {
        changes.add(result);
    }

    void propagation(Supplier<Propagation> result) {
        propagation = result;
    }

    /** 정책을 읽을 때마다 먼저 부른다. 예외를 던지면 읽기가 실패한다. */
    void beforeRead(Runnable action) {
        beforeRead = action;
    }

    /** 다음 apply나 rollback이 WAF에 닿기 직전에 한 번 부른다. */
    void beforeWrite(Runnable action) {
        beforeWrite = once(action, () -> beforeWrite = () -> {});
    }

    /** 다음 apply나 rollback이 정책을 바꾼 뒤 응답을 돌려주기 전에 한 번 부른다. */
    void afterWrite(Runnable action) {
        afterWrite = once(action, () -> afterWrite = () -> {});
    }

    /** 재검증 요청을 하나 보내기 전마다 부른다. */
    void beforeSend(Runnable action) {
        beforeSend = action;
    }

    /** 부르는 동안 다시 불러도 한 번만 돈다. */
    private static Runnable once(Runnable action, Runnable clear) {
        return () -> {
            clear.run();
            action.run();
        };
    }

    /** 이 요청에 걸리는 규칙을 바꾼다. null이면 로그도 응답도 없이 끊는다. */
    void rulesOf(String requestId, List<String> ruleIds) {
        Function<String, List<String>> others = rules;
        rules = id -> id.equals(requestId) ? ruleIds : others.apply(id);
    }

    /** 정책과 상관없이 이 규칙만 막는다. */
    void actuallyBlocks(String... ruleIds) {
        blocked = () -> Set.of(ruleIds);
    }

    private List<String> rulesOf(String requestId) {
        return rules.apply(requestId);
    }

    private Set<String> blockedNow() {
        return blocked.get();
    }

    /** 다른 쪽이 정책을 바꾼다. */
    void changeOutside(String newSpec) {
        spec = newSpec;
        version++;
    }

    PolicySnapshot current() {
        return new PolicySnapshot(spec, "v" + version);
    }

    @Override
    public String assetId() {
        return ASSET;
    }

    @Override
    public URI entryUrl() {
        beforeSend.run();
        return traffic.url();
    }

    @Override
    public PolicySnapshot read() {
        requireNoTransaction();
        beforeRead.run();
        return current();
    }

    /** 이 클래스가 쓴 사양이 아니면 알 수 없다고 답한다. */
    @Override
    public Optional<Set<String>> blockedRules(PolicySnapshot policy) {
        return policy.spec().equals("{}") || policy.spec().startsWith("{\"BLOCK\"")
                ? Optional.of(RULE_ID.matcher(policy.spec())
                        .results()
                        .map(MatchResult::group)
                        .collect(Collectors.toSet()))
                : Optional.empty();
    }

    @Override
    public boolean canChange(PolicySnapshot policy, String ruleId) {
        return !ruleId.startsWith("980");
    }

    @Override
    public Preview preview(PolicySnapshot base, RuleActionChange change) {
        requireCurrent(base);
        return new Preview.Target(new PolicySnapshot(changedBy(change), "not written yet").sha256());
    }

    private static String changedBy(RuleActionChange change) {
        return "{\"" + change.action() + "\":\"" + new TreeSet<>(change.ruleIds()) + "\"}";
    }

    /** 읽은 뒤 버전이 바뀌었으면 거절한다. */
    @Override
    public ChangeResult apply(PolicySnapshot base, RuleActionChange change) {
        startWrite("apply");
        if (!changes.isEmpty()) {
            return changes.poll().get();
        }
        return base.lockToken().equals(current().lockToken()) ? write(changedBy(change)) : new ChangeResult.Conflict();
    }

    @Override
    public Propagation verify(PolicySnapshot applied) {
        requireNoTransaction();
        requireCurrent(applied);
        return propagation.get();
    }

    /** 실제 어댑터처럼 지금 정책이 이미 before면 쓰지 않고, applied도 아니면 거절한다. */
    @Override
    public ChangeResult rollback(PolicySnapshot applied, PolicySnapshot before) {
        startWrite("rollback");
        if (!changes.isEmpty()) {
            return changes.poll().get();
        }
        if (current().sha256().equals(before.sha256())) {
            return new ChangeResult.Applied(current());
        }
        return current().sha256().equals(applied.sha256()) ? write(before.spec()) : new ChangeResult.Conflict();
    }

    private void startWrite(String call) {
        requireNoTransaction();
        writes.add(call);
        beforeWrite.run();
    }

    private ChangeResult write(String newSpec) {
        changeOutside(newSpec);
        changed.add(current().spec());
        ChangeResult written = new ChangeResult.Applied(current());
        afterWrite.run();
        return written;
    }

    /** 워커가 넘긴 사양은 지금 정책과 같아야 한다. DB(JSONB)에 넣었다 꺼낸 사양도 마찬가지다. */
    private void requireCurrent(PolicySnapshot policy) {
        if (!policy.sha256().equals(current().sha256())) {
            throw new AssertionError("not the current policy: " + policy);
        }
    }

    /** 외부 호출을 하는 동안 DB 트랜잭션을 열어 두면 안 된다. */
    private static void requireNoTransaction() {
        if (TransactionSynchronizationManager.isActualTransactionActive()) {
            throw new AssertionError("WAF was called inside a database transaction");
        }
    }
}
