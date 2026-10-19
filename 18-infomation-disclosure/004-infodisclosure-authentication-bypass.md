# Lab: Authentication bypass via information disclosure

## 개요

- **난이도**: Apprentice
- **주제**: Information Disclosure — `TRACE` 메서드 / 커스텀 헤더 노출 / IP 기반 인증 우회
- **링크**: https://portswigger.net/web-security/information-disclosure/exploiting/lab-infoleak-authentication-bypass

## 목표

`TRACE` 메서드로 프런트엔드가 자동 추가하는 **커스텀 HTTP 헤더 이름**을 알아내고,
그 헤더를 이용해 관리자 인증을 우회한 뒤 `carlos` 사용자를 삭제한다.

- 계정: `wiener:peter`

## 배경 개념 — TRACE 와 헤더 신뢰

```
[TRACE 메서드]
  서버가 받은 요청을 그대로 "메아리" 로 돌려주는 HTTP 메서드(진단용).
  → 서버/프록시가 요청에 자동으로 덧붙인 헤더까지 응답 본문에 그대로 보인다.
  → 즉, "내가 보낸 요청" 이 중간에서 어떻게 변형됐는지 관찰할 수 있다.
  보안상 비활성화하는 것이 권장되는 메서드다(정보 노출·XST 등).

[프런트엔드가 추가하는 커스텀 헤더]
  리버스 프록시/로드밸런서가 클라이언트 IP 등을 내부 헤더로 붙이는 경우가 있다.
  예) X-Custom-IP-Authorization: <client-ip>
  백엔드는 이 헤더를 "신뢰된 프런트엔드가 넣은 값" 이라고 가정한다.

[핵심]
  클라이언트가 그 헤더를 직접 위조할 수 있으면,
  "localhost(내부)에서 온 요청" 으로 속여 인증/IP 기반 접근제어를 우회할 수 있다.
```

## 취약 지점

```
[근본 원인]
  1) TRACE 메서드가 활성화되어 요청/자동 추가 헤더가 그대로 반사됨
     → X-Custom-IP-Authorization 헤더의 존재와 용도를 알 수 있다.
  2) 백엔드가 클라이언트가 보낸 X-Custom-IP-Authorization 헤더를 검증 없이 신뢰
  3) 관리자 페이지 접근제어가 "로그인한 관리자" 또는 "로컬 IP(localhost)" 조건인데,
     그 IP 판별을 위조 가능한 헤더 값에 의존
  → 헤더를 127.0.0.1 로 위조하면 관리자 인증 없이 /admin 접근 가능
```

## 공격 단계

### 1단계 — /admin 접근 및 조건 확인

Repeater 에서 관리자 페이지를 요청한다.

```
GET /admin HTTP/1.1
Host: <lab-host>
```

```
[응답]
  Admin interface only available if logged in as an administrator,
  or if requested from a local IP.
```

```
[해석]
  관리자이거나 "로컬 IP" 여야 한다.
  → 로컬 IP 판별이 어떻게 이루어지는지가 우회의 열쇠.
```

### 2단계 — TRACE 로 자동 추가 헤더 확인

같은 요청을 `TRACE` 메서드로 보낸다.

```
TRACE /admin HTTP/1.1
Host: <lab-host>
```

```
[응답 — 요청이 그대로 반사됨]
TRACE /admin HTTP/1.1
Host: <lab-host>
X-Custom-IP-Authorization: <내 IP>
...
```

```
[발견]
  프런트엔드가 X-Custom-IP-Authorization 헤더에 클라이언트 IP 를 담아 전달한다.
  → 이 값으로 "로컬 IP" 여부를 판단한다는 것을 알 수 있다.
```

### 3단계 — 헤더 위조로 우회

요청에 `X-Custom-IP-Authorization: 127.0.0.1` 를 추가해 로컬 요청으로 위장한다.
Burp 에서는 **Proxy > Match and replace** 로 모든 요청에 자동 추가할 수 있다.

```
[Match and replace 규칙]
  Type    : Request header
  Match   : (비움)
  Replace : X-Custom-IP-Authorization: 127.0.0.1
```

```
GET /admin HTTP/1.1
Host: <lab-host>
X-Custom-IP-Authorization: 127.0.0.1
```

### 4단계 — 관리자 페이지 접근 및 사용자 삭제

홈페이지로 이동하면 관리자 패널이 보인다. 그곳에서 `carlos` 사용자를 삭제하면 랩이 해결된다.

```
[정리]
  TRACE /admin → X-Custom-IP-Authorization 헤더 발견
    → 헤더를 127.0.0.1 로 위조
    → "localhost 요청" 으로 인식되어 인증 우회
    → /admin 접근 → carlos 삭제
```

## 관련 개념 정리

```
[TRACE/XST]
  TRACE 가 켜져 있으면 요청 헤더(쿠키 포함)가 반사되어 노출될 수 있다.
  브라우저 XST(Cross-Site Tracing) 공격과도 연결되므로 프로덕션에서는 비활성화.

[IP 기반 접근제어의 함정]
  X-Forwarded-For, X-Real-IP, X-Custom-IP-Authorization 등
  클라이언트가 조작 가능한 헤더로 "내부 IP" 를 판별하면 우회된다.
  신뢰 경계(프록시)에서 헤더를 덮어쓰거나, 앱이 직접 소켓 IP 를 보도록 해야 한다.

[헤더 이름을 알아내는 다른 방법]
  - TRACE 로 요청 반사 확인
  - 에러/디버그 응답, 소스코드, API 문서
  - 프록시/서버 헤더 및 로그
```

## 방어

```
[근본 원칙]
  클라이언트가 보낸 값으로 "신뢰된 내부 요청" 을 판별하지 않는다.
  진단용 메서드/헤더 노출을 최소화한다.

[구체적 방어]
  1. TRACE 비활성화
     - 웹 서버/프록시에서 TRACE, TRACK 등 진단 메서드를 차단(Allow/deny 설정).
     - 불필요한 HTTP 메서드는 허용 목록(Allow) 방식으로 제한.

  2. IP 기반 접근제어 재설계
     - X-Forwarded-For 등 클라이언트 조작 가능 헤더를 신뢰하지 않는다.
     - 신뢰 프록시에서 헤더를 강제로 덮어쓰고, 앱은 실제 연결 IP(remote address)를 사용.
     - 가능하면 IP 대신 강력한 인증/권한(RBAC)으로 통제.

  3. 커스텀 인증 헤더 보호
     - 내부용 헤더는 외부에서 제거/차단하고, 서명·토큰 등으로 위조 불가하게.
     - "로컬이면 인증 생략" 같은 예외 로직을 두지 않는다.

  4. 최소 노출
     - 관리자 인터페이스 접근 조건·내부 구조를 응답에 노출하지 않는다.
     - 에러/디버그 메시지에서 내부 헤더·IP 판별 로직을 숨긴다.
```

## 핵심 정리

- `/admin` 응답이 "관리자이거나 로컬 IP" 여야 접근 가능하다는 조건을 노출했다.
- `TRACE /admin` 으로 요청이 반사되는 것을 이용해, 프런트엔드가 자동 추가하는 `X-Custom-IP-Authorization` 헤더를 발견했다.
- 이 헤더를 `127.0.0.1` 로 위조하자 localhost 요청으로 인식되어 **인증 우회**가 성립했고, 관리자 페이지에서 `carlos` 를 삭제했다.
- 본질은 **"클라이언트가 조작 가능한 헤더를 신뢰해 접근제어를 판단"** 한 것이다.

## 배운 점

- `TRACE` 는 서버가 자동으로 붙이는 헤더까지 그대로 보여주므로 **숨은 헤더/프록시 동작을 정찰**하는 데 유용하다.
- IP 기반 접근제어가 `X-Forwarded-For`/커스텀 헤더에 의존하면 손쉽게 위조되어 우회된다.
- 정보 노출(헤더 이름) 하나가 **인증 우회**라는 직접적인 침해로 이어질 수 있다.
- 방어는 TRACE 비활성화 + 신뢰 경계에서 헤더 강제 정규화 + IP 대신 인증/권한 기반 통제다.
