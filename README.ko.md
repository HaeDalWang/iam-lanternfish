# iam-lanternfish

**우리 AWS 계정에서 누가 관리자 권한까지 갈 수 있을까요?**

여러 AWS 계정의 IAM을 읽어 HTML 파일 하나로 보여 주는 명령줄 도구입니다. 서버나 데이터베이스, 에이전트를 설치하지 않고 AWS에는 읽기 명령만 보냅니다.

[English](README.md) · [빠른 시작](#빠른-시작) · [예시 화면](https://haedalwang.github.io/iam-lanternfish/demo/) · [동작 원리](docs/how-it-works.ko.md)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/map-dark.png">
  <img src="docs/img/map.png" alt="외부 계정에서 관리자까지 이어지는 권한 상승 경로를 보여 주는 지도">
</picture>

가상 회사 acme의 계정 2개를 예시로 만들고 실제 도구로 계산한 화면입니다. 외부 협력사 계정(`777788889999`)이 조건 없이 `partner-support` Role로 들어온 뒤, 1단계(관리자 Role을 쓰는 Lambda 함수 `migrate-orders-2025`의 코드 바꾸기) 만에 관리자가 되는 경로가 보입니다.

## 빠른 시작

Node.js 22 이상이 필요합니다. 내 계정을 볼 때는 AWS CLI v2와, 계정마다 로그인된 프로필이 있어야 합니다. 프로필에 줄 권한은 [필요한 권한](docs/how-it-works.ko.md#필요한-권한)에 있습니다.

```sh
git clone https://github.com/HaeDalWang/iam-lanternfish
cd iam-lanternfish
npm ci --ignore-scripts

# AWS 계정 없이 가상 회사의 예시부터
node iam-lanternfish.mjs --demo

# 내 계정
node iam-lanternfish.mjs --profiles my-profile --regions ap-northeast-2,us-east-1

# 여러 계정을 한 번에: 계정마다 프로필 하나씩 쉼표로. 계정을 넘는 경로도 나옵니다
node iam-lanternfish.mjs --profiles prod,staging,security --regions ap-northeast-2,us-east-1

# 조직 정책(SCP·RCP)이 막은 것까지 계산: 조직의 관리 계정이나 위임받은 계정의 프로필을 따로 준다
node iam-lanternfish.mjs --profiles prod,staging,security --org-profile management --regions ap-northeast-2,us-east-1

# 자동으로 돌리기: 지난 점검에 없던 높은 위험이 있으면 종료 코드 2로 끝남
node iam-lanternfish.mjs --profiles prod --regions ap-northeast-2 --fail-on new-high

# 옵션 전체
node iam-lanternfish.mjs --help
```

매일 자동으로 점검하려면 [정해진 시간에 자동으로 돌리기](docs/scheduled-runs.ko.md)를 보세요. 종료 코드의 뜻과 GitHub Actions 예시가 있습니다.

끝나면 결과 파일 경로와 여는 명령이 출력됩니다. 프로필 하나가 실패해도 나머지는 읽고, 어느 프로필이 왜 실패했는지 끝에 알려 줍니다. 언어는 컴퓨터의 언어를 따릅니다. 한국어면 한국어, 나머지는 영어입니다. `--lang ko`나 화면 위쪽에서 바꿀 수 있습니다.

## 왜 만들었나요

저는 침해사고를 대응해 본 적이 있습니다. 그 뒤로 대응이 얼마나 민감한 일인지 알게 되었습니다. 가장 중요한 것은 결정을 위한 view, 즉 확인입니다. 명확하고, 틀리지 않고, 빠르게 판단할 수 있는 것이 목표입니다.

## 무엇을 보여 주나요

결과 화면에는 보기 3개가 있습니다. 세 화면은 선택한 항목을 공유합니다.

- **지도**(기본): 누가 쓰는지, 어떤 Role인지, 왜 위험한지를 선으로 연결해 보여 줍니다.
- **핵심 질문**: "누가 관리자 권한을 쓸 수 있나?", "계정 외부에서 누가 들어올 수 있나?" 등 질문 8개에 바로 답합니다. "무엇부터 고칠까?"는 한 곳을 고치면 관리자까지 가는 경로가 몇 개 끊기는지 셉니다.
- **표**: Role마다 어떤 위험에 걸렸는지 한 줄로 보여 줍니다.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/ask-dark.png">
  <img src="docs/img/ask.png" alt="누가 관리자 권한을 쓸 수 있는지 경로로 답하는 핵심 질문 화면">
</picture>

- 정책에 적힌 글자가 아니라 와일드카드, Deny, 권한 경계까지 반영해 실제로 허용되는 작업을 계산합니다. `--org-profile`을 주면 SCP·RCP도 반영하고, 그 정책이 막은 위험은 "SCP가 막음"으로 따로 보여 줍니다. 계산에는 오픈소스 `iam-lens`를 씁니다.
- assume, IAM 변경, PassRole, 이미 있는 리소스 바꾸기를 이어 관리자까지 가는 경로를 단계로 보여 줍니다. [pathfinding.cloud](https://github.com/DataDog/pathfinding.cloud)에 공개된 AWS 경로 93개를 가상 계정에서 모두 찾고, 그중 37개는 "조건이 맞을 때만"으로 나옵니다([어떻게 셌는지](docs/how-it-works.ko.md#공개된-경로와-비교)). 대상이 좁은 권한이라도 자기 자신이나 자기가 넘어갈 수 있는 Role을 바꿀 수 있으면 찾습니다. 계정을 넘어가는 경로와 EC2·Lambda·ECS·EKS에 붙은 Role까지 연결합니다.
- GitHub Actions, GitLab, Terraform Cloud, EKS 같은 OIDC 신뢰 정책이 다른 조직이나 모든 파드에 열려 있는지 찾습니다. 제공자마다 필요한 조건은 [AWS 표](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_providers_oidc_secure-by-default.html)를 따릅니다.
- S3 파일, DynamoDB 테이블, SQS 메시지, 로그를 전부 내려받을 수 있는 주체와 환경변수에 적힌 비밀값을 볼 수 있는 주체를 찾습니다. 허용된 작업으로 판정하므로 `ReadOnlyAccess`, `ViewOnlyAccess`, `s3:GetObject`만 막은 Role이 서로 다르게 나옵니다.
- 사용자의 활성 액세스 키마다 나이와 마지막 사용일을 보여 주고, 90일이 넘은 키를 알려 줍니다. 루트 사용자의 키는 `즉시 확인`입니다.
- 위험한 사용자·Role마다 AWS CLI 명령을 보여 줍니다. 되돌릴 수 있는 멈추기가 먼저이고, 백업한 뒤 지우는 명령은 접혀 있습니다. 도구가 실행하지는 않습니다.
- 고른 사용자·Role이 뚫리면 할 수 있는 일을 데이터 유출, 다른 권한 얻기, 계속 남아 있기, 흔적 지우기, 삭제·비용으로 나눠 보여 줍니다. 각각 가능, 조건부, 불가로 답하고 읽지 못한 것에 달려 있으면 모름으로 답합니다.
- CloudTrail에서 최근 7일간 Role이 실제로 assume된 횟수를 사람·다른 계정과 AWS 서비스로 나눠 셉니다. 지난 점검과 비교해 신규 위험과 해소된 위험도 보여 줍니다.
- 읽지 못한 곳은 숨기지 않고 "조회 실패"로 표시합니다. 정책 내용을 못 읽으면 "권한 계산 불가"를 가장 높은 위험도로 올립니다.

## 결과 파일

| 파일 | 용도 |
| --- | --- |
| `map.html` | 사람이 보는 결과입니다. 외부 요청을 하지 않습니다. |
| `findings.json` | AI 에이전트나 스크립트에서 읽는 결과입니다. 위험도는 `high`·`medium`·`low`이고 문구는 한국어(`ko`)와 영어(`en`)가 같이 들어 있습니다. |
| `summary.md` | 짧은 요약입니다. 계정 번호는 뒤 4자리만 나옵니다. |
| `map.json` | 전체 데이터입니다. |

## 얼마나 정확한가요

실제 AWS 계정 하나에서 AWS 정책 시뮬레이터와 2,052건을 비교했습니다. "못 한다"고 했는데 실제로는 되는 경우는 **0건**이었습니다. "된다"고 했는데 안 되는 11건은 모두 해당 리소스에 쓸 수 없는 작업이었고 걸러내도록 고쳤습니다.

고친 뒤 다른 표본 479건에서는 "못 한다"고 잘못 말한 경우가 0건, "된다"고 잘못 말한 경우가 1건이었습니다. 조건이 붙은 권한은 맞고 틀림을 따지지 않고 "조건이 맞을 때만"으로 표시합니다.

이 수치는 작업 하나하나가 허용되는지 계산한 것만 잰 결과입니다. "관리자가 될 수 있나" 같은 위험 판정이 맞는지는 재지 않았습니다. 위험 판정은 가상 데이터 테스트로만 확인합니다.

`npm run compare`로 자기 계정에서 같은 방식의 비교를 해 볼 수 있습니다. 건수와 가린 ARN만 출력합니다. 쓰는 법은 [CONTRIBUTING.md](CONTRIBUTING.md#compare-with-the-aws-policy-simulator)(영어)에 있습니다. 위 수치는 이 스크립트가 생기기 전에 잰 것이라 이 스크립트의 결과가 아닙니다.

## 아직 못 하는 것

- SCP와 RCP는 `--org-profile`로 조직의 관리 계정이나 위임받은 계정의 프로필을 줄 때만 반영합니다. 주지 않으면 실제로는 막힌 권한이 가능하다고 나올 수 있습니다. 실제 조직에서는 아직 확인하지 못했고 가상 데이터로만 확인했습니다.
- 버킷이나 KMS 키 같은 리소스 정책은 반영하지 않습니다. 리소스 정책에서만 허용한 접근은 빠집니다.
- 권한 상승은 2026-12-31에 pathfinding.cloud에 있던 93개를 기준으로 찾습니다. 그 뒤에 공개됐거나 공개되지 않은 길은 놓칩니다.
- CloudFormation 스택, CodeBuild 프로젝트, SageMaker 노트북 같은 리소스는 읽지 않습니다. 이것을 바꾸거나 실행할 수 있으면 그 서비스를 신뢰하는 Role을 모두 "조건이 맞을 때만" 얻을 수 있다고 보여 줍니다. 그래서 실제로는 위험하지 않은 것도 나옵니다.
- Deny가 적힌 정책을 떼어 내서 관리자가 되는 길은 찾지 않습니다.
- 버킷 정책과 KMS 키 정책이 막는 다운로드도 "데이터 전체 내려받기"로 나올 수 있습니다. S3 디렉터리 버킷, RDS, Redshift 같은 다른 저장소는 보지 않습니다.
- 서버에 이미 있는 SSH 키로 접속하거나 EKS 파드에서 명령을 실행하는 경로는 빠집니다. SSM 에이전트와 ECS Exec이 켜져 있는지, EC2 Instance Connect를 쓸 SSH 포트가 열려 있는지는 확인하지 않아 "조건이 맞을 때만"으로 나옵니다.
- 루트 사용자는 액세스 키나 서명 인증서가 있는지만 알려 줍니다. 나이는 보지 않습니다.
- Lambda와 ECS 연결은 AWS Config가 켜져 있고 그 유형을 기록하는 리전에서만 나옵니다. 아니면 "조회 실패"로 알려 줍니다.
- EKS IRSA는 신뢰 정책에 적힌 서비스 어카운트로 보여 줍니다. 그 파드가 실제로 떠 있는지는 확인하지 않습니다.
- AWS 표에 없는 OIDC 제공자(직접 운영하는 GitLab, Google 등)는 열려 있는지 판정하지 않습니다.
- 여러 계정, Lambda·ECS·EKS 연결, OIDC 신뢰 정책 판정, 권한 경계는 실제 계정에서 아직 시험하지 못했습니다. 가상 데이터로만 시험했습니다.

## 보안

- **읽기 전용**: AWS에는 읽기 명령만 보냅니다. Role을 멈추거나 지우는 명령은 복사할 글자로만 보여 주고 실행하지 않습니다. 만들어진 HTML은 외부 요청을 하지 않으며, 필요한 권한은 [필요한 권한](docs/how-it-works.ko.md#필요한-권한)에서 확인할 수 있습니다.
- **비밀값 미수집**: `lambda:ListFunctions`와 `ecs:DescribeTaskDefinition` 응답에는 환경변수 값이 들어 있고 빼는 옵션이 없습니다. 비밀값이 도구로 들어오지 않도록 이 두 API는 부르지 않고 AWS Config로 읽습니다.
- **결과물 주의**: `out/` 폴더에는 계정의 공격 경로가 그대로 들어 있습니다. 명령에 필요해서 프로필 이름과 액세스 키 ID 전체도 들어 있습니다(비밀 키는 AWS가 주지 않으므로 없습니다). 명령 말고 다른 화면에는 키 ID의 뒤 4자리만 나옵니다. 커밋하거나 공개 링크로 올리면 안 됩니다.

## 다른 도구가 더 맞는 경우

| 도구 | 이런 경우에 맞습니다 |
| --- | --- |
| [PMapper](https://github.com/nccgroup/PMapper) | 권한 상승 그래프를 SVG로 만들고 싶을 때 |
| [awspx](https://github.com/ReversecLabs/awspx) | 웹 화면에서 권한 관계를 탐색하고 싶을 때 (Docker 필요) |
| [Cartography](https://github.com/cartography-cncf/cartography) | IAM 외 자산까지 Neo4j에 모으고 싶을 때 |
| [iam-lens](https://github.com/act-security-labs/iam-lens) | 요청 하나하나를 명령줄에서 확인하고 싶을 때 (이 도구가 계산에 쓰는 도구) |
| [IAM Access Analyzer](https://docs.aws.amazon.com/IAM/latest/UserGuide/what-is-access-analyzer.html) | AWS 공식 도구로 특정 리소스에 누가 접근할 수 있는지 확인할 때 |

## 기여

AWS 계정이 없어도 새 판정을 만들고 시험할 수 있습니다. [CONTRIBUTING.md](CONTRIBUTING.md)(영어)를 보세요. 위험한 것을 놓쳤다면 [비공개로 신고](SECURITY.md)해 주세요.

## 라이선스

AGPL-3.0-or-later입니다. 권한 계산에 쓰는 라이브러리 `iam-lens`와 `iam-collect`가 AGPL이기 때문입니다. 설치되는 패키지에는 이 라이브러리들 가운데 실제로 쓰는 파일만 들어 있습니다. 버전과 소스 위치, 바꾼 점은 패키지 안의 `lib/SOURCES.md`에 있습니다.
