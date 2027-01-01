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
- 소개 글 올리기 (6번이 끝난 뒤)

## 할 일

### [duet] 6. 처음 보는 사람이 30초 안에 알게 README 고치기

앞 항목이 끝난 뒤에 한다. 숫자와 화면이 바뀌기 때문이다.

- 첫 그림은 경로 하나만 크게 보여 준다. 지금 그림에는 Role이 20개 넘게 있어 무엇을 봐야 하는지 알기 어렵다. 10초 안팎의 움직이는 그림도 만들어 둘 중 나은 것을 쓴다.
- 첫 문단에 다른 점을 적는다: Deny·조건·권한 경계까지 계산, 여러 단계와 여러 계정을 이은 경로, 서버와 데이터베이스 없이 HTML 파일 하나.
- `npm run coverage` 점수와 `npm run compare` 결과를 넣는다. 2026-12-31에 실제 계정 하나에서 `--seed` 1, 2, 3으로 372건을 비교했고 다른 것은 0건이었다.
- "아직 못 하는 것"에서 실제 계정으로 확인한 것을 뺀다: OIDC 신뢰 정책 판정, 권한 경계. AWS Config로 읽는 Lambda·ECS, EKS 클러스터, 서로 다른 계정 2개 이상은 아직 확인하지 못했다.
- 다른 도구 표를 다시 조사한다. AWSHound, cloud-audit, pathbreak-audit를 넣고, 지금도 설치되는지와 마지막 업데이트를 확인한다. 각 도구의 문서에 적힌 것만 쓰고 확인한 날짜를 적는다. 깎아내리지 않는다.
- `docs/img/map*.png` 4장에는 `관리자로 권한 상승 가능`의 예전 설명이 남아 있다. 새로 찍는다.
- 자세한 설명은 `docs/`로 옮기고 README는 지금의 절반으로 줄인다.

끝난 기준: 이 레포를 처음 보는 에이전트가 README만 읽고 무엇을 하는 도구인지, 다른 도구와 무엇이 다른지, 어떻게 돌리는지를 맞게 답한다.
