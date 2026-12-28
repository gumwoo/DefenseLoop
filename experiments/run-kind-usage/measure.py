"""kind 노드 안의 cgroup v2 값을 읽어 컨테이너별 CPU와 메모리를 잰다. 클러스터에는 아무것도 만들지 않는다.

재기:      python measure.py <결과.csv> <횟수> <간격 초>
다시 보기: python measure.py <결과.csv>
"""

import csv
import itertools
import subprocess
import sys
from pathlib import Path

NODE = "defenseloop-control-plane"
MIB = 1024 * 1024
NAMES = ["namespace", "pod", "container"]
VALUES = ["current", "peak", "swap", "anon", "inactive_file", "cpu_usec", "oom_kill"]

FIND = """
for id in $(crictl ps -q); do
  for value in '{{index .status.labels "io.kubernetes.pod.namespace"}}' \
    '{{index .status.labels "io.kubernetes.pod.name"}}' '{{.status.metadata.name}}' '{{.info.pid}}'; do
    printf '%s ' "$(crictl inspect -o go-template --template "$value" $id)"
  done
  echo
done
"""
READ = """
i=0
while [ $i -lt "$COUNT" ]; do
  echo "T $(date +%s.%N)"
  for d in $DIRS; do
    c=/sys/fs/cgroup$d
    [ -e $c/memory.current ] || continue
    echo "C $d $(cat $c/memory.current) $(cat $c/memory.peak) $(cat $c/memory.swap.current) \
$(awk '$1=="anon"{a=$2} $1=="inactive_file"{f=$2} END{print a, f}' $c/memory.stat) \
$(awk '$1=="usage_usec"{print $2}' $c/cpu.stat) $(awk '$1=="oom_kill"{print $2}' $c/memory.events)"
  done
  i=$((i+1)); if [ $i -lt "$COUNT" ]; then sleep "$GAP"; fi
done
"""


def node(script: str, **env: str) -> str:
    given = [part for name, value in env.items() for part in ("--env", f"{name}={value}")]
    command = ["docker", "exec", *given, NODE, "sh", "-c", script]
    return subprocess.run(command, capture_output=True, text=True, encoding="utf-8", check=True).stdout


def measure(out: Path, count: str, gap: str) -> None:
    names: dict[str, list[str]] = {}
    for line in filter(str.strip, node(FIND).splitlines()):
        namespace, pod, container, pid = line.split()
        names[node(f"cut -d: -f3 /proc/{pid}/cgroup").strip()] = [namespace, pod, container]
    with out.open("w", encoding="utf-8", newline="") as file:
        rows = csv.writer(file, lineterminator="\n")
        rows.writerow(["time", *NAMES, *VALUES])
        now = ""
        for line in node(READ, COUNT=count, GAP=gap, DIRS=" ".join(names)).splitlines():
            kind, first, *values = line.split()
            if kind == "T":
                now = f"{float(first):.2f}"
            else:
                rows.writerow([now, *names[first], *values])


def show(path: Path) -> None:
    found: dict[str, list[dict[str, str]]] = {}
    with path.open(encoding="utf-8", newline="") as file:
        for row in csv.DictReader(file):
            found.setdefault(f"{row['namespace']}/{row['pod']}", []).append(row)
    print(f"{'Pod':60} {'working set':>12} {'peak':>8} {'CPU 평균':>9} {'CPU 최대':>9} OOM")
    for name, rows in sorted(found.items()):
        # kubelet의 working set과 같은 계산이다
        working = max(int(r["current"]) - int(r["inactive_file"]) for r in rows) / MIB
        cpu = [(float(r["time"]), int(r["cpu_usec"]) / 1000) for r in rows]
        steps = [(b - a) / (y - x) for (x, a), (y, b) in itertools.pairwise(cpu)]
        mean = (cpu[-1][1] - cpu[0][1]) / (cpu[-1][0] - cpu[0][0])
        print(
            f"{name:60} {working:9.0f}MiB {int(rows[-1]['peak']) / MIB:5.0f}MiB "
            f"{mean:8.1f}m {max(steps):8.1f}m {rows[-1]['oom_kill']}"
        )


if __name__ == "__main__":
    if len(sys.argv) == 4:
        measure(Path(sys.argv[1]), sys.argv[2], sys.argv[3])
    show(Path(sys.argv[1]))
