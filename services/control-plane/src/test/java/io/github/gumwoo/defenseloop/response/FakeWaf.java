package io.github.gumwoo.defenseloop.response;

import io.github.gumwoo.defenseloop.execution.ChangeResult;
import io.github.gumwoo.defenseloop.execution.PolicySnapshot;
import io.github.gumwoo.defenseloop.execution.Propagation;
import io.github.gumwoo.defenseloop.execution.RuleActionChange;
import io.github.gumwoo.defenseloop.execution.WafAdapter;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.TreeSet;
import java.util.function.Supplier;
import org.springframework.transaction.support.TransactionSynchronizationManager;

/** 메모리 안의 WAF. 다음 호출의 결과를 미리 넣어 둘 수 있다. 넣지 않으면 정상으로 동작하고, 정책은 바로 켜진다. */
class FakeWaf implements WafAdapter {

    static final String ASSET = "asset-fake-waf";

    /** 쓴 호출만 남긴다. */
    final List<String> writes = new ArrayList<>();

    private final Deque<Supplier<ChangeResult>> changes = new ArrayDeque<>();
    private Supplier<Propagation> propagation;
    private RuntimeException readFailure;
    private String spec;
    private int version;

    FakeWaf() {
        reset();
    }

    final void reset() {
        writes.clear();
        changes.clear();
        propagation = () -> Propagation.ACTIVE;
        readFailure = null;
        spec = "{}";
        version = 1;
    }

    /** 다음 apply나 rollback이 이 결과를 낸다. 정책은 바뀌지 않는다. */
    void nextChange(Supplier<ChangeResult> result) {
        changes.add(result);
    }

    void propagation(Supplier<Propagation> result) {
        propagation = result;
    }

    void failRead(RuntimeException failure) {
        readFailure = failure;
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
    public PolicySnapshot read() {
        requireNoTransaction();
        if (readFailure != null) {
            throw readFailure;
        }
        return current();
    }

    @Override
    public ChangeResult apply(PolicySnapshot base, RuleActionChange change) {
        requireCurrent(base);
        return write("apply", "{\"" + change.action() + "\":\"" + new TreeSet<>(change.ruleIds()) + "\"}");
    }

    @Override
    public Propagation verify(PolicySnapshot applied) {
        requireNoTransaction();
        requireCurrent(applied);
        return propagation.get();
    }

    @Override
    public ChangeResult rollback(PolicySnapshot applied, PolicySnapshot before) {
        requireCurrent(applied);
        return write("rollback", before.spec());
    }

    private ChangeResult write(String call, String newSpec) {
        requireNoTransaction();
        writes.add(call);
        if (!changes.isEmpty()) {
            return changes.poll().get();
        }
        changeOutside(newSpec);
        return new ChangeResult.Applied(current());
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
