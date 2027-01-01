# 백로그

`[duet]`이 붙은 항목은 클라우드 에이전트가 맡는다. 위에서부터 하나씩 하고, 앞 항목이 합쳐진 뒤 다음 항목을 시작한다. 같은 파일(`iam-lanternfish.mjs`, `text.json`, `view.html`)을 고치기 때문이다.

## 모든 항목에 적용

- `duet/<이름>` 브랜치에서 하고 PR을 연다. `main` 푸시와 머지는 하지 않는다.
- AWS 계정이 없다. `demo/acme.mjs`에 가상 데이터를 더하고 `npm test`로 확인한다. 실제 계정 번호, 회사 이름, 사람 이름을 넣지 않는다.
- AWS에는 읽기 명령만 보낸다. `lambda:ListFunctions`, `lambda:GetFunction*`, `ecs:DescribeTaskDefinition`, `ec2:DescribeInstanceAttribute`, `ssm:GetParameter*`, `secretsmanager:GetSecretValue`는 부르지 않는다. 응답에 비밀값이 담길 수 있다.
- 틀리게 "안전하다"고 하는 것이 가장 나쁜 오류다. 모르면 모른다고 표시한다.
- 새 판정마다 걸리는 예와 걸리지 않는 예를 하나씩 테스트에 넣는다.
- 새 의존성과 프레임워크를 넣지 않는다. 화면은 `DESIGN.md`를 따른다.
- 화면이 바뀌면 PR에 라이트·다크 캡처를 붙인다. 한국어 문구는 초안으로 두고 PR에 목록을 적는다. 합치기 전에 사람이 검사한다.
- 끝나면 한국어·영어 README와 동작 원리 문서, `npm run demo` 결과를 같이 고친다.

## 사람이 할 일

- Dependabot 알림 켜기
- 첫 릴리스 태그
- 외부 사람이 맡을 만한 일을 GitHub 이슈로 옮기기
- npm 배포: `npm run pack`으로 만든 `dist/iam-lanternfish-<버전>.tgz`를 올린다. 올린 뒤 README의 빠른 시작을 `npx iam-lanternfish`로 바꾼다
- 소개 글 올리기
- 화면 캡처 다시 찍기: `docs/img/map*.png`에는 `관리자로 권한 상승 가능`의 예전 설명이, `docs/img/ask*.png`에는 `무엇부터 고칠까?`가 없는 예전 질문 목록이 남아 있다. 지금은 쓰는 문서가 없어 지워도 된다

## 할 일

지금은 없다.
