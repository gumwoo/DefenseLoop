# 근거 문서

분석 에이전트가 찾아서 인용하는 문서다. 색인하고 찾는 방법은 [근거 검색 설계](../../../docs/design/evidence-search.md)에 있다.

| 파일                   | 내용                                       | 만든 방법                                    |
| ---------------------- | ------------------------------------------ | -------------------------------------------- |
| `crs-rules.jsonl`      | OWASP CRS v4.31.0 규칙 287개의 이름과 설명 | `just knowledge-crs`. 직접 고치지 않는다     |
| `aws-managed-rules.md` | AWS 관리형 규칙 45개의 설명                | AWS 문서를 읽고 우리 말로 다시 씀            |
| `app-routes.md`        | 실습 앱의 경로별 기능과 입력               | Juice Shop v20.5.0의 서버 코드를 보고 직접 씀 |
| `response-guide.md`    | 대응 템플릿을 고르는 때와 고르지 않는 때   | 설계 문서와 라벨 기준서에서 정리             |

## 고칠 때

- Markdown은 `##` 제목 하나가 조각 하나다. 제목 아래 `찾을 키:` 줄에 규칙 ID(`rule:`)나 경로(`route:`)를 적으면 그 키로도 찾는다.
- 평가용 요청 세트의 값, 라벨, 사건의 정답을 적지 않는다. 정답을 미리 알려 주면 평가가 무효가 된다.
- 앱에 일부러 넣은 취약점도 적지 않는다. 경로마다 같은 틀로 기능, 입력, 로그인이 필요한지만 쓴다. 로그 폴더를 로그인 없이 부를 수 있다는 것처럼, 이 사실이 취약점과 겹치는 경로도 있다.
- 입력은 어떤 값을 받는 칸인지까지만 쓴다. 정상 값에 섞일 수 있는 기호를 경로마다 들지 않는다. 평가용 오탐 사건의 모양을 알려 줄 수 있다.
- 고친 뒤에는 다시 색인한다. 바뀐 조각만 새 근거 ID를 받고, 이미 인용한 옛 조각은 그대로 남는다.

## 라이선스

`crs-rules.jsonl`의 규칙 메시지와 영어 설명은 OWASP CRS에서 옮긴 것이다(Apache License 2.0, 전문은 [`LICENSE-crs.txt`](LICENSE-crs.txt)). 원문에서 규칙 식과 파일 관리 안내를 뺐고, 우리 말 분류를 덧붙였다.

> OWASP CRS ver.4.31.0
> Copyright (c) 2006-2020 Trustwave and contributors. All rights reserved.
> Copyright (c) 2021-2026 CRS project. All rights reserved.
>
> The OWASP CRS is distributed under Apache Software License (ASL) version 2.
> Please see the LICENSE file for full details: https://github.com/coreruleset/coreruleset/blob/v4.31.0/LICENSE
