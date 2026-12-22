#!/bin/sh
# coraza-crs 이미지의 entrypoint가 설정 파일을 만든 뒤 caddy 대신 부른다. 규칙 파일(ConfigMap coraza-policy)이 바뀌면 다시 읽게 한다.
#
# coraza-caddy(v2.7.0)는 지시문과 include 경로의 글자가 그대로면 재로드해도 이미 만든 WAF를 다시 쓴다. 파일 내용은 보지 않는다.
# 그래서 규칙 파일만 바꾸고 caddy reload --force를 하면 성공(종료 코드 0)으로 끝나는데 옛 규칙이 남는다.
# 사본을 내용 해시로 이름 지은 폴더에 두고 그 경로를 include해서, 내용이 바뀌면 설정 글자도 바뀌게 한다.
# 확인 기록: experiments/probe-coraza-policy-reload
set -eu

policy=/opt/defenseloop/policy/defenseloop.conf # 없으면(처음 상태) 모든 규칙이 관측이다.
work=/tmp/defenseloop
caddyfile=/etc/caddy/Caddyfile

# 지금 규칙 파일의 사본과 그 사본을 읽는 Caddyfile을 만들고 해시를 출력한다.
prepare() {
  if [ -f "$policy" ]; then cp "$policy" "$work/copy" || return 1; else : >"$work/copy"; fi
  sha=$(sha256sum <"$work/copy" | cut -d ' ' -f 1)
  mkdir -p "$work/$sha" && mv "$work/copy" "$work/$sha/rules.conf" || return 1
  # 표지 요청: 실행기가 이 해시를 헤더로 보내 418을 받으면, 이 규칙 파일이 WAF에 반영된 것이다.
  # CRS보다 앞에 둔다. 차단으로 올린 규칙이 표지 요청을 먼저 막지 않게 한다.
  cat >"$work/$sha/probe.conf" <<RULE || return 1
SecRule REQUEST_HEADERS:X-DefenseLoop-Policy-Sha256 "@streq $sha" "id:10000,phase:1,deny,status:418,log,msg:'DefenseLoop policy probe'"
RULE
  sed -e "s|^\([[:space:]]*\)include /opt/coraza/config\.d/\*\.conf\$|&\n\1include $work/$sha/probe.conf|" \
    -e "s|^\([[:space:]]*\)include /opt/coraza/rules\.d/\*\.conf\$|&\n\1include $work/$sha/rules.conf|" \
    "$work/Caddyfile" >"$work/Caddyfile.next" || return 1
  if [ "$(grep -c "include $work/$sha/" "$work/Caddyfile.next")" != 2 ]; then
    echo "coraza-run: unexpected Caddyfile, policy is not included" >&2
    return 1
  fi
  echo "$sha"
}

watch() {
  loaded=$1
  while sleep 2; do
    # 여기서 난 오류로 루프가 끝나면 Caddy는 계속 도는데 정책은 다시 바뀌지 않는다. 다음 차례에 다시 한다.
    next=$(prepare) || continue
    [ "$next" != "$loaded" ] || continue
    loaded=$next # 재로드가 실패해도 같은 내용을 2초마다 다시 시도하지 않는다.
    if caddy reload --config "$work/Caddyfile.next" --adapter caddyfile; then
      echo "coraza-run: loaded policy $next" >&2
    else
      echo "coraza-run: reload failed for policy $next, previous policy stays" >&2
    fi
  done
}

mkdir -p "$work"
cp "$caddyfile" "$work/Caddyfile"
first=$(prepare)
cp "$work/Caddyfile.next" "$caddyfile"
watch "$first" &
exec caddy run --config "$caddyfile" --adapter caddyfile
