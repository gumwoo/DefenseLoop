"""앱이 평소에 DB를 가장 오래 쓰는 때를 잰다. DB 시간 제한(TS-007)에 정상 동작이 걸리는지 보려는 것이다.

앱의 DB에 소유 계정으로 붙어 0.02초마다 pg_stat_activity를 읽고, 질의마다 가장 오래 돈 시간과
트랜잭션을 연 채 가장 오래 논 시간을 남긴다. 그보다 짧게 끝난 것은 놓칠 수 있다.

DATABASE_URL에 앱의 DB를 넣는다. 저장소 루트에서 실행:
  uv run --project services/agent python experiments/probe-db-connection-cut/longest.py <잴 초> <결과 파일>
"""

import json
import os
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

import psycopg

SAMPLE_SECONDS = 0.02
QUERY = """
    SELECT state, left(regexp_replace(query, '\\s+', ' ', 'g'), 120),
           extract(epoch FROM clock_timestamp() - CASE state WHEN 'active' THEN query_start ELSE state_change END)
    FROM pg_stat_activity
    WHERE backend_type = 'client backend' AND pid <> pg_backend_pid() AND state <> 'idle'
"""


def main() -> None:
    seconds, output = int(sys.argv[1]), Path(sys.argv[2])
    started = datetime.now(UTC)
    longest: dict[tuple[str, str], float] = {}
    samples = 0
    with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as connection:
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            for state, query, elapsed in connection.execute(QUERY):
                longest[state, query] = max(longest.get((state, query), 0), float(elapsed))
            samples += 1
            time.sleep(SAMPLE_SECONDS)
        row = connection.execute("SELECT count(*) FROM waf_event").fetchone()
    result = {
        "startedAt": started.isoformat(timespec="seconds"),
        "seconds": seconds,
        "samples": samples,
        "wafEventsAtEnd": row[0] if row else None,
        "longestSeconds": {
            state: [
                {"seconds": round(elapsed, 3), "query": query}
                for (seen, query), elapsed in sorted(longest.items(), key=lambda item: -item[1])
                if seen == state
            ][:10]
            for state in sorted({state for state, _ in longest})
        },
    }
    output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
