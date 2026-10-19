# Lab: Source code disclosure via backup files

## 개요

- **난이도**: Apprentice
- **주제**: Information Disclosure — `robots.txt` / 숨겨진 디렉터리 / 백업 파일(.bak)을 통한 소스코드 유출
- **링크**: https://portswigger.net/web-security/information-disclosure/exploiting/lab-infoleak-via-backup-files

## 목표

`robots.txt` 를 단서로 숨겨진 백업 디렉터리와 백업 파일을 찾아,
유출된 소스코드에 하드코딩된 **데이터베이스 비밀번호**를 얻어 제출한다.

## 배경 개념 — robots.txt · 백업 파일 · 소스코드 노출

```
[robots.txt]
  검색 엔진 크롤러에게 "수집해도 되는/안 되는" 경로를 알려주는 파일.
  문제는 여기에 "숨기고 싶은 경로" 를 적어두는 경우가 많다는 것.
  → Disallow: /backup  ← 오히려 공격자에게 숨겨진 디렉터리를 알려준다.

[백업 파일(Backup file)]
  편집기/배포 과정에서 남는 사본. 예) .bak, .old, .swp, ~, .zip, .tar.gz
  웹 루트에 그대로 남으면 소스코드가 통째로 다운로드된다.
  → .java.bak, index.php~, config.php.bak 등

[소스코드 노출의 의미]
  소스에는 비밀번호·API 키·DB 접속정보·내부 로직이 하드코딩된 경우가 많다.
  → 경로 하나 노출이 곧 인증정보 탈취로 이어진다.
```

```
[핵심]
  robots.txt 는 "비밀 목록" 이 아니다. 여기에 적힌 경로는 누구나 읽을 수 있다.
  백업 파일은 "원본의 복사본" 이므로 접근제어·필터링 없이 원본 내용을 그대로 준다.
```

## 취약 지점

```
[근본 원인]
  1) robots.txt 의 Disallow 항목으로 숨겨진 /backup 디렉터리의 존재를 노출
  2) /backup 디렉터리가 인증/접근제어 없이 웹에서 접근 가능
  3) 그 안에 소스코드 백업 파일(ProductTemplate.java.bak)이 남아 있음
  4) 소스코드에 DB 비밀번호가 하드코딩되어 있음
```

## 공격 단계

### 1단계 — robots.txt 확인

브라우저 또는 Repeater 로 `/robots.txt` 에 접근한다.

```
GET /robots.txt HTTP/1.1
Host: <lab-host>
```

```
User-agent: *
Disallow: /backup
```

```
[해석]
  크롤러에게 /backup 수집을 금지하고 있지만,
  이 파일을 읽는 공격자에게는 "여기에 무언가 있다" 는 강력한 힌트가 된다.
```

### 2단계 — 숨겨진 디렉터리·백업 파일 탐색

`/backup` 디렉터리에 접근해 파일 목록/파일을 확인한다.

```
GET /backup/ HTTP/1.1
Host: <lab-host>
```

```
ProductTemplate.java.bak   ← 소스코드 백업 파일
```

```
[대안 — Burp Content Discovery]
  Site Map > 우클릭 > Engagement tools > Discover content
  → /backup 디렉터리와 내부 파일을 자동 탐색.
```

### 3단계 — 백업 파일로 소스코드 획득

백업 파일을 직접 요청해 원본 소스코드를 내려받는다.

```
GET /backup/ProductTemplate.java.bak HTTP/1.1
Host: <lab-host>
```

### 4단계 — 소스코드에서 DB 비밀번호 확인

유출된 Java 소스의 DB 연결 부분에서 하드코딩된 비밀번호를 찾는다.

```java
// DB connection builder
String url = "jdbc:postgresql://...";
String password = "<DB_PASSWORD>";   // 하드코딩된 비밀번호
```

랩의 "Submit solution" 에 해당 비밀번호를 입력하면 해결된다.

```
[정리]
  /robots.txt → Disallow: /backup
    → /backup/ProductTemplate.java.bak 접근
    → 소스코드 내 하드코딩된 DB 비밀번호 획득
```

## 정보 노출 탐색 포인트 정리

```
[크롤러용 파일 / 숨은 경로]
  - /robots.txt, /sitemap.xml : 숨기려는 경로의 힌트
  - /.git/, /.svn/ : 버전 관리 이력 노출
  - /backup, /old, /tmp, /dev : 개발·백업 산출물

[백업 파일 확장자/패턴]
  - .bak, .old, .orig, .save, .swp, .tmp, ~
  - .zip, .tar.gz, .rar
  - <file>.php.bak, <file>.java.bak, <file>.jsp.bak

[도구]
  - Burp Content Discovery / Intruder + wordlist
  - feroxbuster, ffuf, gobuster, dirsearch
  - Burp Scanner, Site Map > Find comments

[확인 절차]
  1) robots.txt/sitemap 에서 숨은 경로 수집
  2) 디렉터리 리스팅 여부 확인
  3) 백업 확장자 조합으로 원본 소스 요청
  4) 소스에서 자격증명·키·내부 경로 추출
```

## 방어

```
[근본 원칙]
  웹 루트에 소스/백업/버전관리 산출물을 두지 않는다.
  robots.txt 를 비밀 경로 은닉 수단으로 쓰지 않는다.

[구체적 방어]
  1. 백업/임시 파일 제거
     - 편집기 백업(.bak, .swp, ~), 배포 아카이브를 웹 루트 밖으로 옮기거나 삭제.
     - 빌드/배포 파이프라인에서 백업 파일 자동 제거.

  2. 버전 관리/개발 산출물 차단
     - .git, .svn, .env, 소스맵 등을 웹에서 접근 불가로 설정.
     - 웹 서버 설정으로 확장자/경로 deny 룰 적용.

  3. robots.txt 재검토
     - 숨기려는 경로를 나열하지 않는다(비밀 은닉 목적으로 사용 금지).
     - 공개해도 되는 경로만 안내.

  4. 자격증명 하드코딩 금지
     - DB 비밀번호·API 키는 소스에 넣지 않고 시크릿 관리 시스템/환경변수 사용.
     - 유출 시 즉시 교체할 수 있도록 키 로테이션 체계 마련.

  5. 정기 스캔
     - 숨은 디렉터리·백업 파일·버전관리 노출을 자동 점검.
```

## 핵심 정리

- `/robots.txt` 의 `Disallow: /backup` 이 숨겨진 디렉터리의 존재를 알려줬다.
- `/backup/ProductTemplate.java.bak` 백업 파일로 소스코드가 그대로 유출됐고, 그 안에 DB 비밀번호가 하드코딩되어 있었다.
- 정보 노출은 **"숨기려는 시도(robots.txt·백업·은닉 경로)" 가 오히려 단서가 되는** 대표 사례다.
- 방어는 **백업/버전관리 산출물 제거 + 웹 루트 밖 보관 + 자격증명 하드코딩 금지 + 정기 스캔**이다.

## 배운 점

- `robots.txt` 는 접근을 막는 파일이 아니라 **누구나 읽을 수 있는 힌트 파일**이다.
- 백업 파일은 원본 소스의 복사본이라, 존재만으로 소스코드 전체가 유출된다.
- 소스코드 노출은 하드코딩된 **DB 비밀번호·키** 탈취로 직결된다.
- Burp Content Discovery 로 `/backup` 같은 숨은 디렉터리를 자동 탐색할 수 있다.
