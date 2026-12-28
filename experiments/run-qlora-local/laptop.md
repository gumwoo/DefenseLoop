# 노트북에서 4B 확인하기

이 저장소를 처음 받는 노트북(RTX 4070 Laptop 8GB, RAM 32GB, Windows)에서 `laptop-4b` 확인을 끝내는 순서다. 무엇을 왜 보는지, 통과 기준, 예측은 [README](README.md)에 있다. 여기에는 할 일만 적는다.

**하는 일**: Qwen3-4B를 4비트로 불러 레코드 8건으로 40 step 학습하고, 어댑터를 저장했다가 새 프로세스에서 다시 부른다. 성능을 재는 일이 아니고, 만든 어댑터는 쓰지 않는다.

**끝나면 옮길 것**: 홈 폴더의 `qlora-laptop-4b/result.json`, `qlora-laptop-4b-gpu.csv`, `qlora-laptop-4b-log.txt`.

## 하지 않는 것

- 코드, 프리셋, 통과 기준을 고치지 않는다. 실패해도 결과로 남긴다.
- `eval/`과 `waf/requests/`의 `test`, `holdout` 자료를 열거나 검색하지 않는다. 나중에 한 번만 채점할 평가 자료다. 저장소 전체를 검색할 때도 뺀다.
- 노트북에서 커밋하거나 푸시하지 않는다. 어댑터와 모델은 어디에도 올리지 않는다.
- `just setup`, `just check`, `just local-up`은 돌리지 않는다. `.env`, DB, Docker, AWS 로그인도 쓰지 않는다.

## 1. 준비물

사람이 PowerShell에서 직접 설치한다. 약관 동의나 관리자 확인을 물을 수 있다. 끝나면 터미널과 쓰던 코딩 도구를 모두 껐다 켠다. 이미 떠 있던 프로그램은 새로 설치한 명령을 찾지 못한다.

```powershell
winget install --id Git.Git -e
winget install --id astral-sh.uv -e
winget install --id Casey.Just -e
```

- NVIDIA 드라이버가 580 이상이어야 한다. `nvidia-smi --query-gpu=name,driver_version --format=csv`로 본다. 낮으면 드라이버부터 올린다.
- C 드라이브에 20GB는 비어 있어야 한다. 모델과 패키지가 약 11.5GB를 쓰고, 에이전트 패키지와 Python 3.13, 3.14가 더 든다. Python은 `uv`가 받으므로 따로 설치하지 않는다.
- Node.js는 이 확인에 쓰지 않는다. `.claude/settings.json`의 hook이 Node.js를 부르므로, 없으면 hook 오류가 뜰 수 있다. 무시해도 된다.

## 2. 받아 두기

여기부터는 모두 **Git Bash**에서 한다. `just`가 `sh`를 쓴다. PowerShell만 쓰는 도구라면 블록을 저장소 밖의 `.sh` 파일(UTF-8, 줄 끝 LF)로 저장해 `& "C:\Program Files\Git\bin\bash.exe" -l <파일>`로 돌린다. PowerShell에서 그냥 `bash`를 부르면 WSL이 뜰 수 있다.

```sh
cd ~
git clone https://github.com/gumwoo/DefenseLoop.git
cd ~/DefenseLoop
export UV_FROZEN=1 PYTHONUTF8=1
just qlora-download laptop-4b
just training-export s1-v2 "$HOME/records-test.jsonl"
```

- 약 10.2GB를 받는다. 제한 시간이 있는 도구라면 백그라운드로 돌린다. 끊기면 `cd ~/DefenseLoop`부터 다시 돌린다.
- `UV_FROZEN=1`은 `uv`의 판이 달라도 `uv.lock`을 고치지 않게 한다. `PYTHONUTF8=1`은 로그의 한글이 깨지는 것과, 한글을 쓰지 못하는 Windows에서 중간에 멈추는 것을 막는다. 새 셸마다 다시 넣어야 해서 아래 블록에도 들어 있다.
- 마지막 명령의 출력에 `473건을 썼다`가 있으면 준비가 된 것이다. 뒤에 붙는 `max_length` 안내는 할 일이 아니다. `records-test.jsonl`은 지워도 된다.

## 3. 돌리기 직전

1. 전원을 연결하고 절전을 막는다.
2. Ollama, Docker Desktop, 브라우저, 게임처럼 GPU나 RAM을 쓰는 프로그램을 끈다.
3. 저장소를 최신으로 맞추고 VRAM을 본다. GPU 서버에서 쓸 학습 코드를 미리 확인하는 일이라 `main`에서 돌린다.

   ```sh
   cd ~/DefenseLoop
   git switch main && git pull --ff-only
   git status --short
   nvidia-smi --query-gpu=memory.free,memory.total,driver_version --format=csv
   ```

   - `git status`에는 아무것도 나오지 않아야 한다.
   - 필요한 VRAM의 예측은 5.7GB다. 6,000MiB보다 적게 비어 있으면 무엇이 쓰는지 찾아 끈다. 더 비울 수 없으면 그 값을 적고 돌린다.

4. PowerShell에서 공유 GPU 메모리를 재서 적어 둔다. 도는 동안의 값과 견줄 기준이다. 단위는 바이트다.

   ```powershell
   (Get-Counter '\GPU Adapter Memory(*)\Shared Usage').CounterSamples | Select-Object InstanceName, CookedValue
   ```

## 4. 돌리기

2026-12-28에는 처음부터 끝까지 약 7분 30초 걸렸다. 제한 시간이 있는 도구라면 백그라운드로 돌린다. 도는 동안 GPU를 쓰는 다른 일을 하지 않는다. 이 블록은 나누지 말고 한 번에 돌린다.

```sh
cd ~/DefenseLoop
export UV_FROZEN=1 PYTHONUTF8=1
out="$HOME/qlora-laptop-4b"
nvidia-smi --query-gpu=timestamp,memory.used,memory.free,utilization.gpu,temperature.gpu \
  --format=csv,noheader,nounits -l 2 > "$out-gpu.csv" &
sampler=$!
just qlora-check laptop-4b "$out" 2>&1 | tee "$out-log.txt"
code=${PIPESTATUS[0]}
kill "$sampler"
echo "종료 코드 $code" | tee -a "$out-log.txt"
```

- 성공했는지는 도구가 알려 주는 종료 코드가 아니라 로그 끝의 `종료 코드` 줄로 본다. 0이어야 한다.
- 다시 돌릴 때는 `out`의 이름을 바꾼다(예: `qlora-laptop-4b-2`). 그러면 로그와 CSV도 새 이름이 된다. 앞의 결과는 지우지 않는다.
- 도는 동안 3절의 공유 GPU 메모리를 한두 번 더 잰다. Windows는 VRAM이 모자라도 오류 없이 시스템 메모리로 넘긴다. 기준보다 크게 늘었으면 VRAM에 다 들어가지 않은 것이다.

## 5. 결과 보기

`통과`가 9줄이고 `실패`가 없으면 성공이다. 아래 명령으로 옮겨 적을 값을 뽑는다.

```sh
cd ~/DefenseLoop
export UV_FROZEN=1 PYTHONUTF8=1
out="$HOME/qlora-laptop-4b"
uv run --project training python - "$out/result.json" <<'PY'
import json, statistics, sys

result = json.load(open(sys.argv[1], encoding="utf-8"))
train, reload = result["train"], result["reload"]
for name, passed in result["checks"].items():
    print("통과" if passed else "실패", name)
print("커밋", train.get("commit", "없음"))
print("시작할 때 빈 VRAM(GB)", round(train["environment"]["vramFreeGB"], 2))
print("학습 때 최대 VRAM(GB)", round(train["memory"]["vramReservedPeakGB"], 2))
print("다시 불렀을 때 최대 VRAM(GB)", round(reload["memory"]["vramReservedPeakGB"], 2))
print("최대 RAM(GB)", round(train["memory"]["ramPeakGB"], 2))
print("step당(초)", round(min(train["stepSeconds"]), 1), "~", round(max(train["stepSeconds"]), 1))
print("40 step(초)", round(sum(train["stepSeconds"])))
losses = train["losses"]
print("epoch 평균 loss", round(statistics.fmean(losses[:8]), 3), "->", round(statistics.fmean(losses[-8:]), 3))
PY
```

보고할 것은 이 출력, 공유 GPU 메모리(돌리기 전과 도는 동안), 예상과 달랐던 점이다. 확인하지 못한 것은 확인하지 못했다고 적는다.

## 6. 옮기기

맨 위에 적은 세 파일을 데스크톱으로 옮긴다. 저장소에는 데스크톱에서 `results/laptop-4b.json`과 `results/laptop-4b-gpu.csv`로 넣는다. 로그에는 Windows 사용자 이름이 든 경로가 있으므로 저장소에 넣지 않는다.

`result.json`이 없으면 `qlora-laptop-4b/train.json`을 대신 옮긴다. 그것도 없으면 로그와 CSV만 옮긴다. `train.json`의 `error`에는 개인 경로가 들어갈 수 있으므로 저장소에 넣기 전에 본다.

## 막혔을 때

| 나온 것                                                          | 할 일                                                                                                  |
| ---------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------ |
| `could not find the shell`                                       | Git Bash에서 돌리고 있는지 본다                                                                        |
| `no justfile found`                                              | `cd ~/DefenseLoop`를 먼저 한다                                                                         |
| `mkdir`이 실패함                                                 | `out` 폴더가 이미 있다. 이름을 바꾼다                                                                  |
| `고정한 해시와 다르다`                                           | 받은 파일이 다르다. 그 파일을 쓰지 말고 `~/.cache/huggingface/hub`에서 그 모델 폴더를 지워 다시 받는다 |
| `No CUDA GPUs are available`, 또는 NVIDIA 드라이버가 낮다는 오류 | `nvidia-smi`에 RTX 4070이 보이는지, 드라이버가 580 이상인지 본다                                       |
| `레코드를 만든 때와 … 다르다`                                    | `main`의 최신이 맞는지, 고친 파일이 없는지 본다. 레코드를 다시 만들지 않는다                           |
| 메모리 부족, 또는 `실패 VRAM 안에 들어감`                        | 결과를 그대로 둔다. 다른 프로그램을 더 끄고 새 이름으로 한 번만 다시 돌린다                            |
| 그 밖의 오류나 `실패`                                            | 고치지 않는다. 6절대로 남은 파일을 옮긴다                                                              |

오류의 원인은 `train.json`에 없고 로그에만 있을 수 있다. 그래서 실패했을 때는 로그를 꼭 옮긴다. 실패도 쓸모 있는 결과다. 서버를 켜기 전에 무엇을 고칠지 알려 준다.
