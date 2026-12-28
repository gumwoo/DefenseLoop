"""results/의 원자료에서 training loss와 validation loss를 읽어 loss.svg로 그린다."""

import json
import math
from pathlib import Path

RESULTS = Path(__file__).parent / "results"
OUT = Path(__file__).parent / "loss.svg"
INK, MUTED, GRID, TRAIN, VALIDATION = "#191919", "#666666", "#e4e4e4", "#257de0", "#f47230"
WIDTH, HEIGHT, TOP, PLOT_W, PLOT_H = 860, 424, 108, 356, 232
RING = 'stroke="#fff" stroke-width="2"'
LEFTS, LAST_STEP, LOW, HIGH = (56, 476), 210, 0.001, 1.0


def text(x: float, y: float, body: str, size: int = 13, fill: str = MUTED, extra: str = "") -> str:
    return f'<text x="{x:.1f}" y="{y:.1f}" font-size="{size}" fill="{fill}" {extra}>{body}</text>'


def panel(left: int, name: str) -> list[str]:
    train = json.loads((RESULTS / f"full-{name}-result.json").read_text(encoding="utf-8"))["train"]
    losses, validation = train["losses"], train["validationLosses"]
    epoch = len(losses) // (len(validation) - 1)

    def x(step: float) -> float:
        return left + PLOT_W * step / LAST_STEP

    def y(loss: float) -> float:
        assert LOW <= loss <= HIGH, loss
        return TOP + PLOT_H * math.log(HIGH / loss) / math.log(HIGH / LOW)

    data = train["data"]
    title = f"{name}: train {data['used']}건, validation {sum(group['records'] for group in data['validation'])}건"
    parts = [text(left, TOP - 16, title, 14, INK, 'font-weight="600"')]
    for tick in (1, 0.1, 0.01, 0.001):
        parts.append(f'<path d="M{left} {y(tick):.1f}h{PLOT_W}" stroke="{GRID}"/>')
        parts.append(text(left - 8, y(tick) + 4, f"{tick:g}", 12, MUTED, 'text-anchor="end"'))
    for number in range(len(validation)):
        label = f"epoch {number}" if number else "학습 전"
        anchor = "middle" if number else "start"
        parts.append(text(x(number * epoch), TOP + PLOT_H + 20, label, 12, MUTED, f'text-anchor="{anchor}"'))
        if number:
            parts.append(
                text(x(number * epoch), TOP + PLOT_H + 36, f"step {number * epoch}", 11, MUTED, 'text-anchor="middle"')
            )
    points = " ".join(f"{x(step):.1f},{y(loss):.1f}" for step, loss in enumerate(losses, 1))
    parts.append(
        f'<polyline points="{points}" fill="none" stroke="{TRAIN}" stroke-width="1.5" stroke-linejoin="round"/>'
    )
    for number, loss in enumerate(validation):
        parts.append(f'<circle cx="{x(number * epoch):.1f}" cy="{y(loss):.1f}" r="5.5" fill="{VALIDATION}" {RING}/>')
        # 선이 지나는 곳에서도 읽히게 글자 둘레를 바탕색으로 두른다
        halo = 'stroke="#fff" stroke-width="4" paint-order="stroke" stroke-linejoin="round"'
        if number:
            parts.append(text(x(number * epoch), y(loss) - 26, f"{loss:.4f}", 12, INK, f'text-anchor="middle" {halo}'))
        else:
            parts.append(text(x(0) + 18, y(loss) + 4, f"{loss:.4f}", 12, INK, halo))
    return parts


body = [
    text(LEFTS[0] - 36, 28, "LoRA 학습 loss", 17, INK, 'font-weight="600"'),
    f'<path d="M{LEFTS[0] - 36} 52h20" stroke="{TRAIN}" stroke-width="2"/>',
    text(LEFTS[0] - 10, 56, "training loss (step마다)"),
    f'<circle cx="{LEFTS[0] + 172}" cy="52" r="5" fill="{VALIDATION}"/>',
    text(LEFTS[0] + 184, 56, "validation loss (epoch마다)"),
]
for left, name in zip(LEFTS, ("s1-v2", "s1-v3"), strict=True):
    body += panel(left, name)
body.append(
    text(
        LEFTS[0] - 36,
        HEIGHT - 16,
        "y축은 log scale. 두 데이터 버전은 validation 레코드가 달라 validation loss를 서로 비교할 수 없다.",
        12,
    )
)
font = "Pretendard, 'Malgun Gothic', 'Apple SD Gothic Neo', 'Noto Sans KR', sans-serif"
OUT.write_text(
    f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {WIDTH} {HEIGHT}" width="{WIDTH}" height="{HEIGHT}" '
    f'font-family="{font}" role="img">'
    f"<title>s1-v2와 s1-v3 LoRA 학습의 training loss와 validation loss</title>"
    f'<rect width="100%" height="100%" fill="#fff"/>\n' + "\n".join(body) + "\n</svg>\n",
    encoding="utf-8",
    newline="\n",
)
