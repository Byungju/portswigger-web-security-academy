# Lab: Information disclosure on debug page

## 개요

- **난이도**: Apprentice
- **주제**: Information Disclosure — 개발자 주석(HTML comment) / 디버그 페이지 노출 / `phpinfo()` 환경변수 유출
- **링크**: https://portswigger.net/web-security/information-disclosure/exploiting/lab-infoleak-on-debug-page

## 목표

홈페이지 소스에 남아 있는 **HTML 주석**에서 숨겨진 경로를 찾아 접근하고,
디버그 페이지가 노출한 정보에서 `SECRET_KEY` 환경변수 값을 얻어 제출한다.

## 배경 개념 — 주석과 디버그 페이지

```
[개발자 주석(Developer comments)]
  HTML/JS 소스에는 개발·디버깅 중 사용한 주석이 종종 남는다.
  예) <!-- Debug: /cgi-bin/phpinfo.php -->
  사용자 화면에는 안 보이지만 "소스 보기" 로는 그대로 보인다.
  → 숨겨진 엔드포인트·내부 경로·TODO·자격증명 단서가 노출될 수 있다.

[디버그 페이지(Debug page)]
  개발/운영 편의를 위해 만든 진단 페이지가 프로덕션에 그대로 열려 있는 경우.
  대표적으로 PHP 의 phpinfo() 는 서버 환경변수·설정·모듈·경로 등을 전부 출력한다.
  → SECRET_KEY, DB 접속정보, API 키 같은 민감 값이 그대로 드러난다.

[핵심]
  화면에 안 보인다고 안전한 것이 아니다.
  "소스/주석/응답 헤더" 와 "인증 없이 열린 진단 페이지" 는 대표적인 정보 노출 지점이다.
```

## 취약 지점

```
[근본 원인]
  1) 프로덕션 HTML 에 개발용 주석이 남아 있어 숨겨진 경로를 알려준다.
  2) 그 경로(/cgi-bin/phpinfo.php)가 인증/접근제어 없이 외부에 열려 있다.
  3) phpinfo() 가 SECRET_KEY 등 환경변수를 필터링 없이 출력한다.
  → 주석(단서) → 디버그 페이지(정보) → 비밀키 탈취로 이어진다.
```

## 공격 단계

### 1단계 — 홈페이지 소스/주석에서 경로 찾기

홈페이지를 열고 소스를 확인한다. Burp 에서는
**Target > Site Map > 우클릭 > Engagement tools > Find comments** 로 주석만 추출할 수 있다.

```html
<!-- Debug: <a href="/cgi-bin/phpinfo.php">Debug</a> -->
```

```
[의미]
  개발자가 디버깅용으로 남긴 주석이 "Debug" 페이지 경로를 그대로 노출한다.
```

### 2단계 — 디버그 페이지 접근

노출된 경로로 요청을 보낸다(인증 없이 접근 가능한지 확인).

```
GET /cgi-bin/phpinfo.php HTTP/1.1
Host: <lab-host>
```

```
[결과]
  phpinfo() 출력 페이지가 그대로 반환된다.
  → 디버그 모드/진단 페이지가 프로덕션에서 열려 있음(open)을 확인.
```

### 3단계 — 디버그 페이지에서 SECRET_KEY 확인

phpinfo 출력에는 Environment / PHP Variables / 서버 설정 등이 포함된다.
그 안에서 `SECRET_KEY` 환경변수 값을 찾는다.

```
Environment
  ...
  SECRET_KEY = <값>
```

### 4단계 — 솔루션 제출

랩의 "Submit solution" 에 찾은 `SECRET_KEY` 값을 입력하면 해결된다.

```
[정리]
  HTML 주석 → /cgi-bin/phpinfo.php 경로 발견
    → 인증 없이 디버그 페이지 접근
    → phpinfo 환경변수에서 SECRET_KEY 탈취
```

## 정보 노출 탐색 포인트 정리

```
[소스/응답에서 단서 찾기]
  - HTML 주석: <!-- ... --> , JS 주석 // , /* */
  - 숨겨진 input, data-* 속성, 내부 URL·API 경로
  - 응답 헤더(Server, X-Powered-By), 에러/디버그 힌트

[흔한 디버그/진단 엔드포인트]
  - PHP: /phpinfo.php, /info.php, /test.php
  - 프레임워크 디버그 콘솔, /debug, /actuator, /console
  - 개발용 상태 페이지, health/metrics 엔드포인트

[Burp 활용]
  - Target > Site Map > Engagement tools > Find comments : 주석 일괄 추출
  - Content Discovery(Intruder / wordlist) 로 숨은 경로 탐색
  - Repeater 로 후보 경로 직접 요청·응답 확인
```

## 방어

```
[근본 원칙]
  프로덕션 빌드에는 개발/디버그 흔적을 남기지 않고, 진단 페이지는 외부에 노출하지 않는다.

[구체적 방어]
  1. 주석 제거
     - 빌드/배포 시 HTML·JS 주석, 내부 경로, TODO 를 제거(주석 제거 플러그인).
     - 소스맵/디버그 정보도 프로덕션에서 비활성화.

  2. 디버그 페이지 차단
     - phpinfo(), 디버그 콘솔, 개발용 진단 페이지를 프로덕션에서 삭제/비활성화.
     - 불가피하면 인증·IP 제한·내부망 전용으로 접근제어.

  3. 설정·환경변수 보호
     - 비밀키·DB 정보는 환경변수로 관리하되, 진단 출력에 노출되지 않도록 필터링.
     - phpinfo 등 진단 함수 출력 자체를 막는다.

  4. 최소 노출 원칙
     - 에러/디버그/버전 정보를 사용자에게 반환하지 않는다(제네릭 에러 페이지).
     - 불필요한 엔드포인트·파일은 배포 산출물에서 제거.

  5. 점검 자동화
     - 배포 전 주석/숨은 경로/진단 페이지 스캔을 파이프라인에 포함.
```

## 핵심 정리

- 홈페이지 HTML 주석에 `<!-- Debug: /cgi-bin/phpinfo.php -->` 가 남아 있어 숨겨진 디버그 경로를 발견했다.
- 해당 경로가 인증 없이 열려 있었고, `phpinfo()` 출력에서 `SECRET_KEY` 환경변수가 그대로 노출됐다.
- 정보 노출은 **화면에 보이지 않는 곳(주석·소스·진단 페이지)** 에 숨어 있으며, 작은 단서 하나가 비밀키 탈취로 이어질 수 있다.
- 방어는 **주석 제거 + 디버그 페이지 차단 + 환경변수/진단 출력 보호 + 최소 노출**이다.

## 배운 점

- HTML 주석은 단순한 흔적이 아니라 **숨겨진 엔드포인트를 알려주는 정찰 단서**다.
- 디버그/진단 페이지(phpinfo 등)가 프로덕션에 열려 있으면 환경변수·설정·경로가 통째로 노출된다.
- Burp 의 **Find comments / Site Map / Content Discovery** 로 주석과 숨은 경로를 체계적으로 찾을 수 있다.
- 화면에 안 보인다고 안전하지 않으며, 프로덕션 산출물에서 개발 흔적을 제거하는 것이 기본 방어다.
