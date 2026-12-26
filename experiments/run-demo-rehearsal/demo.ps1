# 녹화할 때 쓰는 짧은 명령. 저장소 루트에서 불러온다: . .\experiments\run-demo-rehearsal\demo.ps1
# WAF가 localhost:18090에 열려 있어야 한다. IP로 부르면 규칙 920350에 걸린다.
# 응답에는 회원 이메일이 들어 있어 화면에는 건수만 보여 준다.

function prompt { 'PS> ' }  # 폴더 경로를 화면에 내지 않는다
$Host.UI.RawUI.WindowTitle = 'DefenseLoop'
if (Get-Module PSReadLine) { [Microsoft.PowerShell.PSConsoleReadLine]::ClearHistory() }  # 위 화살표로 지난 명령이 나오지 않게 한다. 기록 파일은 그대로다

$search = 'http://localhost:18090/rest/products/search?q='
$normal = $search + 'apple'
$attack = $search + "%27%29%29%20UNION%20SELECT%20id,email,password,4,5,6,7,8,9,10%20FROM%20Users--"

function Send-Request($url) {
    $file = Join-Path $env:TEMP 'defenseloop-demo.json'
    $code = curl.exe -s -o $file -w '%{http_code}' $url
    if ($code -ne '200') { return "HTTP $code" }
    $rows = @((Get-Content $file -Raw -Encoding UTF8 | ConvertFrom-Json).data)
    $emails = @($rows | Where-Object { $_.name -like '*@*' }).Count
    "HTTP $code, 결과 $($rows.Count)행, 회원 이메일 $($emails)개"
}

function Test-Link($from, $to, $port) {
    $code = "import socket" + [char]10 + "try:" + [char]10 + " socket.create_connection(('$to', $port), 3); print('open')" + [char]10 + "except OSError as e: print(type(e).__name__)"
    $result = kubectl --context kind-defenseloop -n shop exec "deploy/$from" -- python -c $code
    # 정책에 막히면 답이 오지 않아 TimeoutError다. 다른 실패를 막혔다고 하지 않는다.
    $state = switch ($result) { 'open' { '연결됨' } 'TimeoutError' { '막힘(TimeoutError)' } default { "확인 못 함($_)" } }
    if (-not $state) { $state = '확인 못 함' }
    "$from -> ${to}:$port $state"
}
