package io.github.gumwoo.defenseloop.response;

import io.github.gumwoo.defenseloop.execution.ChangeResult;
import io.github.gumwoo.defenseloop.execution.PolicySnapshot;
import io.github.gumwoo.defenseloop.execution.Preview;
import io.github.gumwoo.defenseloop.response.PolicyRecords.Revision;
import io.github.gumwoo.defenseloop.response.PolicyRecords.SinceWrite;
import io.github.gumwoo.defenseloop.response.ResponseWorker.Progress;
import java.util.Optional;
import java.util.UUID;

/**
 * 대응으로 정책을 바꾸는 대상의 종류 하나. 무엇을 바꾸고 무엇으로 판정할지를 맡는다. 나눈 이유는 docs/adr/ADR-012-response-target.md에 있다.
 *
 * <p>정책을 쓰고 되돌리는 순서, 이어받기, 사건 전이는 {@link ResponseWorker}가 맡는다. 정책을 읽고 쓰거나 재는 일은 트랜잭션 밖에서 부른다. 사건과 함께 저장해야 하는 것은
 * 여기서 저장하지 않고 결과에 담는다.
 */
interface ResponseTarget {

    /** 바꿀 것을 정한 결과. */
    sealed interface Planned {

        /**
         * @param save 바꿀 내용을 저장한다. 사건을 옮기는 트랜잭션에서 부른다. 따로 저장하면, 그 뒤에 죽은 작업이 다시 시도할 때마다 이미 저장한 것에 걸린다
         * @param reason 사건 기록에 남길 문구
         */
        record Ready(Runnable save, String reason) implements Planned {}

        /** 바꿀 것이 없거나 정하지 못했다. 사람에게 넘긴다. */
        record Nothing(String reason) implements Planned {}
    }

    /** 재거나 기다린 뒤 할 일. 메서드마다 적어 둔 것만 돌려준다. 다른 것을 돌려주면 워커가 예외를 던져 작업이 끝나지 않는다. */
    sealed interface Step {

        /** 다음 작업으로 넘어간다. */
        record Next(Progress progress) implements Step {}

        /**
         * 쓴 정책이 켜진 것을 보고 다음 작업으로 넘어간다. 감사 로그에 남는다. 켜졌는지 모르는 채 넘어가면 {@link Next}다.
         *
         * @param sinceWrite 켜진 것을 본 때 잰 시간
         */
        record Active(Progress progress, SinceWrite sinceWrite) implements Step {}

        /** 아직 알 수 없다. 조금 뒤 같은 작업을 다시 한다. */
        record Again() implements Step {}

        /** @param changed 대응을 정한 뒤 바뀐 것. "이"나 "가"까지 적는다 */
        record PlanAgain(String changed) implements Step {}

        record RollBack(String reason) implements Step {}

        /** 정책을 지금 그대로 두고 사람에게 넘긴다. */
        record HandOver(String reason) implements Step {}

        record Resolved(String reason) implements Step {}
    }

    /** 대응안 하나가 바꿀 것. */
    interface Change {

        String assetId();

        /** 바꿀 것을 정할 때의 정책 사양 해시. 적용할 때 정책이 이것과 다르면 쓰지 않는다. */
        String baseSha256();

        /** 정책 말고 정할 때의 기준이 바뀌었으면 무엇이 바뀌었는지. {@link Step.PlanAgain}처럼 적는다. */
        Optional<String> outdated();

        PolicySnapshot read();

        /** {@link #apply}가 쓸 사양의 해시를 미리 낸다. */
        Preview preview(PolicySnapshot base);

        /** 예외는 결과를 모른다는 뜻이다. 정책이 바뀌었을 수도 있다. */
        ChangeResult apply(PolicySnapshot base);

        /** 지금 정책이 applied와 같을 때만 before로 되돌린다. 이미 before와 같으면 쓰지 않고 Applied를 돌려준다. 예외의 뜻은 {@link #apply}와 같다. */
        ChangeResult rollback(PolicySnapshot applied, PolicySnapshot before);

        /** 되돌린 것으로 끝나지 않고 사람이 봐야 하면 그 이유. 사건을 잠근 트랜잭션에서 부른다. */
        Optional<String> unfinishedAfterRollback(Progress progress);

        /**
         * 바꾸기 전 정책으로 기준을 잰다.
         *
         * @param requireHeld 오래 걸리는 일의 사이사이에 부른다. 계속하면 안 되면 예외를 던진다
         * @return Next, Again, PlanAgain, HandOver
         */
        Step measureBaseline(Revision before, Progress progress, Runnable requireHeld);

        /** 기준이 다 모였으면 빈 값. 아니면 할 일(Again, PlanAgain, HandOver). 정책을 쓴 적이 없을 때만 부른다. */
        Optional<Step> awaitBaseline(Progress progress);

        /**
         * 쓴 정책이 켜졌는지 보고, 켜졌으면 다시 잰다.
         *
         * @param requireHeld {@link #measureBaseline}과 같다
         * @return Active, Next, Again, RollBack, HandOver, Resolved
         */
        Step confirm(Revision applied, Progress progress, Runnable requireHeld);

        /** 바꾸기 전후를 견줘 판정한다. Again, RollBack, HandOver, Resolved를 돌려준다. */
        Step reverify(Revision applied, Progress progress);
    }

    /** 이 대상의 작업 이름 앞에 붙는 것. 실행기마다 자기 작업만 가져가게 한다. DB의 행 정책(V17)도 이 이름으로 나눈다. */
    String jobPrefix();

    /** 사유와 로그에 쓰는 이름. 뒤에 "이"와 "을"을 붙이므로 받침이 있어야 한다. */
    String policyName();

    /** 바꿀 대상이 하나라도 설정돼 있는지. 없으면 워커가 작업을 가져가지 않는다. */
    boolean isConfigured();

    boolean handles(String assetId);

    /** 대응안이 바꿀 것을 정한다. 저장하지는 않는다. */
    Planned plan(UUID incidentId, UUID planId, String assetId);

    /** 저장해 둔, 이 대응안이 바꿀 것. */
    Optional<Change> changeOf(UUID planId);
}
