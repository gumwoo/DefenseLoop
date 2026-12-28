#!/bin/sh
# 역할 계정에 비밀번호와 로그인을 주고, 스키마가 올라오면 자산을 넣는다. 여러 번 돌려도 된다.
# 접속 정보는 PG* 환경 변수로 받는다. 역할의 비밀번호는 /passwords/<역할>에 있다.
set -eu

for file in /passwords/*; do
  account="defenseloop_$(basename "$file" | tr - _)"
  # 비밀번호는 명령줄에 적지 않고 psql이 파일에서 읽는다.
  psql -X -q -v ON_ERROR_STOP=1 -v account="$account" -v file="$file" <<'SQL'
\set password `cat :'file'`
SELECT format('CREATE ROLE %I', :'account') WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = :'account') \gexec
ALTER ROLE :"account" LOGIN PASSWORD :'password';
SQL
done
echo "계정 준비됨"

# 스키마는 control-plane Pod의 초기화 컨테이너가 올린다. 자산이 없을 때 생긴 사건은 사람에게 가고, 나중에 넣어도 풀리지 않는다.
for _ in $(seq 120); do
  if [ "$(psql -X -qAt -c "SELECT to_regclass('public.asset') IS NOT NULL")" = t ]; then
    psql -X -q -v ON_ERROR_STOP=1 <<'SQL'
INSERT INTO asset (id, kind, name, environment) VALUES
  ('asset-aws-waf', 'WAF_WEB_ACL', 'aws-waf', 'AWS'),
  ('asset-juice-shop', 'WEB_APP', 'juice-shop', 'AWS'),
  ('asset-shop', 'K8S_NAMESPACE', 'shop', 'AWS')
ON CONFLICT DO NOTHING;
SQL
    echo "자산 준비됨"
    exit 0
  fi
  sleep 2
done
echo "4분이 지나도 asset 테이블이 없다. control-plane Pod의 migrate 컨테이너 로그를 본다." >&2
exit 1
