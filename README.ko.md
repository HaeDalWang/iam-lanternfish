# iam-lanternfish

**우리 AWS 계정에서 누가 관리자 권한까지 갈 수 있을까요?**

AWS 계정의 IAM을 읽어, 누가 어떤 길로 관리자가 되는지 HTML 파일 하나로 보여 주는 명령줄 도구입니다.

- **정책 문구만 훑지 않고 실제로 허용되는지 계산합니다.** Deny, 조건, 권한 경계까지 반영합니다. 옵션을 주면 조직 정책(SCP·RCP)도 반영합니다.
- **길을 끝까지 잇습니다.** Role로 넘어가기, 권한 바꾸기, Lambda 코드 바꾸기 같은 여러 단계와 여러 계정을 이어서 봅니다. 여러 계정을 잇는 것은 아직 가상 데이터로만 시험했습니다.
- **서버도 데이터베이스도 없습니다.** AWS에는 읽기 명령만 보내고, 결과는 내 컴퓨터에만 남습니다.

[English](README.md) · [예시 화면](https://haedalwang.github.io/iam-lanternfish/demo/) · [사용 안내](docs/guide.ko.md) · [동작 원리](docs/how-it-works.ko.md)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/path-dark.svg">
  <img src="docs/img/path.svg" alt="외부 계정 777788889999가 조건 없이 partner-support Role로 들어와 Lambda 함수 migrate-orders-2025의 코드를 바꾸고 관리자 Role data-migration-lambda를 얻는 경로">
</picture>

가상 회사의 계정 2개를 이 도구로 계산해서 나온 경로 가운데 하나입니다. Lambda 함수는 붙어 있는 Role의 권한으로 돌기 때문에, 코드를 바꿀 수 있으면 그 Role의 권한을 얻습니다. 전체는 [예시 화면](https://haedalwang.github.io/iam-lanternfish/demo/)에서 볼 수 있습니다.

## 빠른 시작

Node.js 22 이상이 필요합니다. 내 계정을 볼 때는 AWS CLI v2와, 계정마다 로그인된 프로필이 있어야 합니다([필요한 권한](docs/how-it-works.ko.md#필요한-권한)).

```sh
git clone https://github.com/HaeDalWang/iam-lanternfish
cd iam-lanternfish
npm ci --ignore-scripts

# AWS 계정 없이 가상 회사의 예시부터
node iam-lanternfish.mjs --demo

# 내 계정. 여러 계정은 프로필을 쉼표로: --profiles prod,staging,security
# --regions에는 EC2·Lambda·ECS·EKS를 쓰는 리전을 적습니다
node iam-lanternfish.mjs --profiles my-profile --regions ap-northeast-2,us-east-1
```

끝나면 결과를 여는 명령이 나옵니다. 조직 정책까지 보려면 조직의 관리 계정이나 위임된 관리자 계정의 프로필을 `--org-profile`로 더합니다. 나머지 옵션은 `--help`에 있습니다. 매일 자동으로 점검하는 방법은 [정해진 시간에 자동으로 돌리기](docs/scheduled-runs.ko.md)에 있습니다.

## 왜 만들었나요

저는 침해사고를 대응해 본 적이 있습니다. 그 뒤로 대응이 얼마나 민감한 일인지 알게 되었습니다. 가장 중요한 것은 결정을 위한 view, 즉 확인입니다. 명확하고, 틀리지 않고, 빠르게 판단할 수 있는 것이 목표입니다.

## 무엇을 알 수 있나요

- 누가 관리자가 될 수 있는지, 어디부터 고치면 되고 그러면 경로가 몇 개 끊기는지
- 외부 계정이나 GitHub Actions 같은 외부 로그인(OIDC)으로 누가 들어올 수 있는지
- 누가 데이터를 전부 내려받거나 비밀값을 읽을 수 있는지, 그 사용자나 Role이 탈취되면 무엇이 가능한지
- 위험한 Role을 못 쓰게 막는 명령과 되돌리는 명령. 보여 주기만 하고 실행하지 않습니다
- 지난 점검 뒤로 새로 생긴 위험과 해소된 위험, 오래된 액세스 키

## 얼마나 믿을 수 있나요

- **공개된 권한 상승 경로:** [pathfinding.cloud](https://github.com/DataDog/pathfinding.cloud)의 AWS 경로 93개를 가상 계정에서 모두 찾습니다. 그중 37개는 이 도구가 읽지 않는 설정에 따라 달라져 "조건이 맞을 때만"으로 나옵니다(`npm run coverage`, [어떻게 셌는지](docs/how-it-works.ko.md#공개된-경로와-비교)).
- **권한 계산:** 실제 계정 하나에서 AWS 정책 시뮬레이터와 372건을 비교했고 모두 같았습니다(2026-12-31, `npm run compare`). 조건이 붙은 권한은 비교에서 빠집니다.
- **못 읽은 것은 숨기지 않습니다.** "조회 실패"로 적고, 정책을 못 읽은 Role은 가장 높은 위험도로 올립니다.

**경로가 안 나왔다고 안전한 것은 아닙니다.** 버킷·KMS 키 정책은 아직 반영하지 않습니다. 여러 계정(2개 이상)을 잇는 경로, AWS Config로 읽는 Lambda·ECS, EKS 클러스터, SCP·RCP는 실제 계정에서 확인하지 못했습니다. 전체 목록은 [아직 못 하는 것](docs/guide.ko.md#아직-못-하는-것)에 있습니다.

**결과 폴더 `out/`에는 계정의 공격 경로가 그대로 들어 있습니다.** 커밋하거나 공개 링크로 올리지 마세요([보안](docs/guide.ko.md#보안)).

## 다른 도구가 더 맞는 경우

서버나 그래프 데이터베이스 없이 관리자까지 가는 길과 먼저 고칠 곳을 보고 싶다면 이 도구가 맞습니다. 이런 경우에는 다른 도구가 더 맞습니다.

| 도구 | 이런 경우에 맞습니다 | 기본 브랜치의 마지막 커밋 |
| --- | --- | --- |
| [AWSHound](https://github.com/AWSHound/AWSHound) | BloodHound에서 AWS 공격 경로를 보고 싶을 때. Deny, 권한 경계, SCP까지 계산합니다 | 2026-08-18 |
| [cloud-audit](https://github.com/gebalamariusz/cloud-audit) | IAM뿐 아니라 25개 AWS 서비스의 설정을 점검하고 고치는 명령과 Terraform까지 받고 싶을 때 | 2026-09-08 |
| [pathbreak-audit](https://github.com/pathbreak-io/pathbreak-audit) | 계정 하나의 위험한 권한을 명령줄에서 훑고 줄일 권한을 제안받고 싶을 때 | 2026-12-29 |
| [PMapper](https://github.com/nccgroup/PMapper) | 권한 상승 그래프를 SVG로 만들고 싶을 때 | 2022-02-03 |
| [awspx](https://github.com/ReversecLabs/awspx) | 웹 화면에서 권한 관계를 탐색하고 싶을 때 (Docker 필요) | 2021-08-25 |
| [Cartography](https://github.com/cartography-cncf/cartography) | IAM 외 자산까지 Neo4j에 모으고 싶을 때 | 2026-12-31 |
| [iam-lens](https://github.com/act-security-labs/iam-lens) | 요청 하나하나를 명령줄에서 확인하고 싶을 때 (iam-lanternfish도 권한 계산에 씁니다) | 2026-12-26 |
| [IAM Access Analyzer](https://docs.aws.amazon.com/IAM/latest/UserGuide/what-is-access-analyzer.html) | AWS 공식 도구로 특정 리소스에 누가 접근할 수 있는지 확인할 때 | AWS가 운영 |

2027-01-01에 각 도구의 문서와 저장소를 보고 적었습니다. 직접 설치해 비교한 것은 아닙니다.

## 기여와 라이선스

AWS 계정이 없어도 새 탐지 규칙을 만들고 시험할 수 있습니다. [CONTRIBUTING.md](CONTRIBUTING.md)(영어)를 보세요. 이 도구가 위험한 것을 놓쳤다면 [비공개로 신고](SECURITY.md)해 주세요.

AGPL-3.0-or-later입니다. 권한 계산에 쓰는 `iam-lens`와 `iam-collect`가 AGPL이기 때문입니다. npm 패키지에는 이 라이브러리들 가운데 실제로 쓰는 파일만 들어 있고, 버전과 소스 위치, 바꾼 점은 패키지 안의 `lib/SOURCES.md`에 있습니다.
