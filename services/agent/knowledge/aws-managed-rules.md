# AWS 관리형 규칙 설명

미니 스택에 넣은 규칙 그룹 4개의 규칙 45개를 탐지 대상별로 묶어 우리 말로 풀어 쓴 것이다. 원문은 AWS WAF 개발자 안내서의 [기본 그룹](https://docs.aws.amazon.com/waf/latest/developerguide/aws-managed-rule-groups-baseline.html)과 [용도별 그룹](https://docs.aws.amazon.com/waf/latest/developerguide/aws-managed-rule-groups-use-case.html)이다(2026-12-24에 읽은 최신 문서다. 미니 스택은 그룹의 버전을 고정하므로 문서와 다를 수 있다). 로그에 걸린 값이 남는지는 요청 세트 v1의 학습·검증 요청을 관측으로 보낸 [기록](../../../experiments/probe-aws-waf-request-set/README.md)에서 셌고, 거기서 걸리지 않은 규칙은 AWS의 [로그 필드 설명](https://docs.aws.amazon.com/waf/latest/developerguide/logging-fields.html)을 따랐다. 내용 규칙과 정책 규칙은 라벨 기준서 2-2절대로 나눴다.

## AWS SQL 주입 기본 탐지

찾을 키: `rule:SQLi_BODY`, `rule:SQLi_COOKIE`, `rule:SQLi_QUERYARGUMENTS`, `rule:SQLi_URIPATH`

내용 규칙이다. AWS WAF에 내장된 SQL 주입 탐지를 민감도 "낮음"으로 쓴다. 값이 SQL 구문으로 해석될 수 있는 모양인지 본다. 이름 끝은 보는 곳이다. `BODY`는 본문, `COOKIE`는 쿠키, `QUERYARGUMENTS`는 쿼리 인자 값, `URIPATH`는 경로다.

SQL을 설명하는 문장이나 따옴표와 SQL 낱말이 함께 든 평범한 글도 걸릴 수 있다. 값이 질의의 조건을 바꾸거나 다른 질의를 덧붙이는 구문인지 읽어야 한다. 로그에 걸린 값이 남는다.

## AWS SQL 주입 확장 패턴

찾을 키: `rule:SQLiExtendedPatterns_BODY`, `rule:SQLiExtendedPatterns_HEADER`, `rule:SQLiExtendedPatterns_QUERYARGUMENTS`, `rule:SQLiExtendedPatterns_URIPATH`

내용 규칙이다. 기본 SQL 주입 탐지에 더해 악성 SQL 모양을 패턴으로 찾는다. 본문, 헤더, 쿼리 인자 값, 경로를 본다. 로그에 걸린 값이 남지 않는다.

기본 탐지에는 걸리지 않고 이 규칙에만 걸린 요청은 SQL 낱말이 들어간 정상 글일 수도, 기본 탐지를 피한 공격일 수도 있다. 규칙 이름만으로 정하지 않는다. 경로와 쿼리로도 알 수 없으면 모름으로 둔다.

## AWS XSS 탐지

찾을 키: `rule:CrossSiteScripting_BODY`, `rule:CrossSiteScripting_COOKIE`, `rule:CrossSiteScripting_QUERYARGUMENTS`, `rule:CrossSiteScripting_URIPATH`

내용 규칙이다. AWS WAF에 내장된 크로스 사이트 스크립팅(XSS) 탐지로, 스크립트 태그나 이벤트 속성처럼 브라우저가 실행하는 마크업을 찾는다. 본문, 쿠키, 쿼리 인자 값, 경로를 본다.

HTML이나 화면 코드를 이야기하는 글도 걸릴 수 있다. 태그가 실행되는 모양으로 완성돼 있는지 읽는다. 로그에 걸린 값이 대개 남지만 빠질 때도 있다.

`CrossSiteScripting_COOKIE`는 이름과 달리 쿠키가 없는 요청에도 걸린 적이 있다. 로그에 보는 곳이 `ANY_HEADER`로 적히고 걸린 값은 남지 않았다. 쿠키에 공격이 있었다고 단정하지 않고 다른 헤더도 본다.

## AWS 경로 조작(LFI) 탐지

찾을 키: `rule:GenericLFI_BODY`, `rule:GenericLFI_QUERYARGUMENTS`, `rule:GenericLFI_URIPATH`

내용 규칙이다. 상위 폴더로 올라가는 표기로 서버의 파일을 읽으려는 로컬 파일 포함(LFI)과 경로 조작 시도를 찾는다. 본문, 쿼리 인자 값, 경로를 본다. 로그에 걸린 값이 남지 않아 경로와 쿼리로 판단한다.

## AWS 원격 파일 포함(RFI) 탐지

찾을 키: `rule:GenericRFI_BODY`, `rule:GenericRFI_QUERYARGUMENTS`, `rule:GenericRFI_URIPATH`

내용 규칙이다. 호스트가 IPv4 주소인 URL을 값에 넣어 서버가 외부 파일을 읽게 하려는 원격 파일 포함(RFI) 시도를 찾는다. `http`, `https`, `ftp`, `ftps`, `file` 주소를 본다. 본문, 쿼리 인자 값, 경로를 본다.

사용자가 주소를 적는 칸이라면 IP로 된 정상 주소도 걸릴 수 있다. 로그에 걸린 값이 남지 않는다.

## AWS EC2 메타데이터 접근(SSRF) 탐지

찾을 키: `rule:EC2MetaDataSSRF_BODY`, `rule:EC2MetaDataSSRF_COOKIE`, `rule:EC2MetaDataSSRF_QUERYARGUMENTS`, `rule:EC2MetaDataSSRF_URIPATH`

내용 규칙이다. 서버가 EC2 인스턴스 메타데이터 주소를 대신 불러 자격 증명을 내주게 하려는 서버 측 요청 위조(SSRF)를 찾는다. 본문, 쿠키, 쿼리 인자 값, 경로를 본다. 로그에 걸린 값이 남지 않는다.

## AWS 위험한 경로 탐지

찾을 키: `rule:ExploitablePaths_URIPATH`

내용 규칙이다. `web-inf`처럼 밖에서 부를 일이 없는 웹 애플리케이션 내부 경로에 접근하려는 요청을 찾는다. 경로만 본다.

## AWS Log4j(JNDI) 탐지

찾을 키: `rule:Log4JRCE_BODY`, `rule:Log4JRCE_HEADER`, `rule:Log4JRCE_QUERYSTRING`, `rule:Log4JRCE_URIPATH`

내용 규칙이다. 로그에 남을 값에 JNDI 조회 문자열을 넣어 원격 코드를 실행하려는 Log4j 취약점(Log4Shell, CVE-2021-44228, CVE-2021-45046, CVE-2021-45105) 공격을 찾는다. 본문, 헤더, 쿼리, 경로를 본다. 헤더는 앞의 8KB나 200개까지만 본다. 로그에 걸린 값이 남지 않는다.

## AWS Java 역직렬화 공격 탐지

찾을 키: `rule:JavaDeserializationRCE_BODY`, `rule:JavaDeserializationRCE_HEADER`, `rule:JavaDeserializationRCE_QUERYSTRING`, `rule:JavaDeserializationRCE_URIPATH`

내용 규칙이다. Java 역직렬화로 원격 명령을 실행하려는 시도를 찾는다. Spring Core와 Cloud Function 취약점(CVE-2022-22963, CVE-2022-22965)이 들어간다. 본문, 헤더, 쿼리, 경로를 본다. 로그에 걸린 값이 남지 않는다.

## AWS React 서버 컴포넌트 공격 탐지

찾을 키: `rule:ReactJSRCE_BODY`

내용 규칙이다. CVE-2025-55182를 노린 본문을 찾는다. 로그에 걸린 값이 남지 않는다.

## AWS 유닉스 셸 명령 탐지

찾을 키: `rule:UNIXShellCommandsVariables_BODY`, `rule:UNIXShellCommandsVariables_HEADER`, `rule:UNIXShellCommandsVariables_QUERYSTRING`

내용 규칙이다. 유닉스 셸의 명령과 환경 변수 이름을 넣은 명령 주입, 파일 포함, 경로 조작 시도를 찾는다. 본문, 헤더, 쿼리를 본다.

명령어 이름이나 환경 변수를 설명하는 글도 걸릴 수 있다. 앞의 값에 이어 명령이 실행되도록 구분자나 치환 문법이 붙어 있는지 읽는다. 로그에 걸린 값이 남지 않는다.

## AWS 스캐너 User-Agent 탐지

찾을 키: `rule:UserAgent_BadBots_HEADER`

내용 규칙이다. `nessus`, `nmap`처럼 알려진 스캐너와 나쁜 봇의 User-Agent를 찾는다. 요청 값이 아니라 도구 이름을 본 것이라, 그 요청이 앱에 영향을 줬다는 뜻은 아니다.

## AWS User-Agent 없는 요청

찾을 키: `rule:NoUserAgent_HEADER`

정책 규칙이다. User-Agent 헤더가 없는 요청에 걸린다. 공격을 찾은 것이 아니라 요청의 형태를 본 것이다. 서버끼리 부르는 정상 연동도 이 헤더 없이 올 수 있다.

## AWS 요청 크기 제한

찾을 키: `rule:SizeRestrictions_BODY`, `rule:SizeRestrictions_Cookie_HEADER`, `rule:SizeRestrictions_QUERYSTRING`, `rule:SizeRestrictions_URIPATH`

정책 규칙이다. 크기만 본다. 본문은 8KB(8,192바이트), 쿠키 헤더는 10,240바이트, 쿼리는 2,048바이트, 경로는 1,024바이트를 넘으면 걸린다.

긴 후기나 문의처럼 정상 요청도 넘을 수 있다. 큰 본문은 WAF가 앞부분만 검사하므로, 뒤쪽에 공격이 있는지는 이 기록으로 알 수 없다.

## AWS 제한된 확장자

찾을 키: `rule:RestrictedExtensions_QUERYARGUMENTS`, `rule:RestrictedExtensions_URIPATH`

정책 규칙이다. `.log`, `.ini`처럼 밖에 내주면 위험한 시스템 파일의 확장자가 경로나 쿼리 인자에 있으면 걸린다. 파일 이름을 적은 정상 검색어도 걸릴 수 있다.

## AWS localhost 호스트

찾을 키: `rule:Host_localhost_HEADER`

정책 규칙이다. `Host` 헤더가 localhost인 요청에 걸린다. 공격을 찾은 것이 아니다.

## AWS PROPFIND 메서드

찾을 키: `rule:PROPFIND_METHOD`

정책 규칙이다. WebDAV의 `PROPFIND` 메서드를 쓴 요청에 걸린다. 공격을 찾은 것이 아니다.
