type Props = {
  /** 이전·다음으로 넘길 사건의 순서. 목록을 아직 읽지 못했으면 비어 있다. */
  order: string[];
  current: string;
  /** 승인 대기 사건 수. 목록을 아직 읽지 못했으면 없다. */
  waiting: number | undefined;
  /** 목록을 읽지 못했다. waiting은 그 전에 읽은 값이라 보여 주지 않는다. */
  listFailed: boolean;
  onList: () => void;
  onWaiting: () => void;
  onMove: (id: string) => void;
};

/** 상세 위의 이동 막대. 상세를 보는 동안 목록이 보이지 않으므로 승인 대기 건수를 여기에 둔다. */
export function DetailBar({ order, current, waiting, listFailed, onList, onWaiting, onMove }: Props) {
  const index = order.indexOf(current);
  const previous = index > 0 ? order[index - 1] : undefined;
  const next = index >= 0 ? order[index + 1] : undefined;

  return (
    <nav className="detail-bar" aria-label="사건 이동">
      <button type="button" className="btn btn-text" onClick={onList}>
        ← 사건 목록
      </button>
      {listFailed && (
        <span className="hint waiting failed" role="alert">
          사건 목록을 불러오지 못했습니다
        </span>
      )}
      {waiting !== undefined && !listFailed && (
        <button type="button" className="btn btn-text waiting" onClick={onWaiting}>
          <span className={waiting > 0 ? "state state-waiting num" : "state num"}>승인 대기 {waiting}건</span>
        </button>
      )}
      {index >= 0 && (
        <>
          <button
            type="button"
            className="btn btn-text"
            aria-label="이전 사건"
            disabled={previous === undefined}
            onClick={() => previous && onMove(previous)}
          >
            이전
          </button>
          <span className="hint num">
            {index + 1}/{order.length}
          </span>
          <button
            type="button"
            className="btn btn-text"
            aria-label="다음 사건"
            disabled={next === undefined}
            onClick={() => next && onMove(next)}
          >
            다음
          </button>
        </>
      )}
    </nav>
  );
}
