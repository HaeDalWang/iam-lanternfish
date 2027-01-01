# 동작 원리

여러 AWS 계정의 IAM과 컴퓨트 연결, CloudTrail 기록을 읽어 실제로 허용되는 권한과 관리자까지의 경로를 계산합니다. 결과는 위험도별로 정리해 HTML 파일(`map.html`)과 JSON 파일(`findings.json`, `map.json`), 짧은 요약(`summary.md`)으로 저장합니다.

```mermaid
flowchart LR
  A[읽기] --> B[권한 계산] --> C[연결 찾기] --> D[경로 탐색] --> E[위험도 판정] --> F[비교]
```

## 예시로 따라가기

가상 회사 `acme`의 계정 2개 예시에서 `partner-support` Role이 `즉시 확인`으로 판정되는 과정입니다. 예시 데이터는 모두 지어낸 것이며 계산은 실제 도구가 합니다.

1. 외부 협력사 계정(`777788889999`)이 조건 없이 `partner-support` Role을 assume할 수 있습니다.
2. `partner-support` Role은 Lambda 함수의 코드를 바꾸고 실행할 수 있습니다.
3. Lambda 함수 `migrate-orders-2025`가 관리자 Role을 쓰므로, 코드를 바꾸면 관리자 권한을 얻습니다. (1단계)
4. 관리자로 가는 경로가 있고 외부에서 조건 없이 assume할 수 있으므로 `즉시 확인`으로 판정합니다.

## 1. 읽기

계정마다 AWS CLI로 읽기 명령만 보내 아래 정보를 수집합니다. 읽지 못한 항목은 숨기지 않고 `조회 실패`로 표시합니다.

- **프로필**: 같은 계정을 가리키는 프로필이 여럿이면 먼저 적은 것 하나로만 읽고 나머지는 건너뛰었다고 알립니다. 그 프로필이 IAM을 읽지 못할 때만 다음 프로필을 씁니다.
- **IAM**: 계정 전체 IAM 정보(`get-account-authorization-details`)와 붙어 있는 AWS 관리형 정책의 현재 버전을 읽습니다. 관리형 정책 버전은 내용이 바뀌지 않으므로 사용자 캐시 폴더(리눅스 `~/.cache`, 맥 `~/Library/Caches`, 윈도우 `%LOCALAPPDATA%` 아래 `iam-lanternfish`)에 두고 다시 씁니다.
- **컴퓨트**: EC2 인스턴스와 AWS Config에 기록된 Lambda·ECS의 Role을 읽습니다. `lambda:ListFunctions`와 `ecs:DescribeTaskDefinition` 응답에는 환경변수 값이 들어 있고 빼는 옵션이 없어, 비밀값이 도구로 들어오지 않도록 AWS Config로 읽습니다(Config가 켜진 리전에서만 나옵니다). Config가 Lambda나 ECS를 기록하지 않으면 0개로 보이는 대신 `조회 실패`에 나옵니다.
- **EKS**: IRSA는 신뢰 정책에 적힌 네임스페이스와 서비스 어카운트를 그대로 컴퓨트로 봅니다. Pod Identity는 `pods.eks.amazonaws.com`을 신뢰하는 Role이 있을 때만 클러스터마다 연결 목록을 읽습니다. 목록 API(`ListPodIdentityAssociations`)는 Role을 주지 않아서 연결 하나마다 `DescribePodIdentityAssociation`을 부릅니다.
- **CloudTrail**: 최근 7일간 Role이 실제로 assume된 기록을 읽습니다. "사람·다른 계정"과 "AWS 서비스" 두 가지로 나눠 횟수만 남기고 원문은 저장하지 않습니다.

## 2. 권한 계산

정책에 적힌 문자열이 아니라 실제로 허용되는 작업을 계산합니다. 사용자·Role마다 붙은 정책, 그룹 정책, 와일드카드, `Deny`, 권한 경계를 오픈소스 `iam-lens`로 합쳐 구합니다.

**대상 제한 없음**은 `Resource`가 `*`일 때만이 아닙니다. 그 계정(또는 한 리전)의 같은 종류 리소스를 전부 가리키는 ARN(예: `arn:aws:iam::111122223333:role/*`)과, 그 종류를 전부 빼지는 않은 `NotResource`도 같게 봅니다.

조건은 그 조건이 적힌 문장의 대상에만 적용합니다. 예를 들어 AWS 관리형 정책 `AmazonECS_FullAccess`는 모든 Role을 ECS 작업에 넘길 수 있지만, EC2에는 이름이 `ecsInstanceRole`로 시작하는 Role만 넘길 수 있습니다. `iam-lens`는 이런 두 문장(Statement)을 하나로 합쳐 버립니다. 그래서 문장의 합집합·교집합·차집합 계산을 `permissions.mjs`에서 직접 만든 것으로 바꿔 씁니다. 조건부 `Deny`가 있거나 정책과 권한 경계의 대상이 일부만 겹치면 "조건이 맞을 때만"으로 봅니다. `npm test`는 무작위로 만든 정책 500개에서 이 계산을 문장 하나하나를 직접 평가한 답과 비교합니다.

그 작업을 쓸 수 없는 리소스에 적힌 권한은 뺍니다(예: 버킷 하나를 대상으로 적은 `s3:ListAllMyBuckets`). 버킷·KMS 키 같은 리소스 정책은 반영하지 않습니다.

### 조직 정책(SCP·RCP)

조직 정책은 조직의 관리 계정이나 위임된 관리자 계정에서만 읽을 수 있습니다. 그 계정의 프로필을 `--org-profile`로 주면 계정마다 루트까지 거치는 OU와 거기 붙은 정책을 모두 읽어 같이 계산합니다. 막히는지는 `iam-lens`가 계산합니다.

- 조직 정책이 막아서 빠진 위험은 "SCP가 막음"으로 따로 보여 줍니다(`findings.json`의 `blocked`). 위험 개수에는 넣지 않습니다.
- 위험의 일부만 막혔으면 남은 위험에 "조직 정책이 일부를 막음"과 정책이 없을 때의 위험을 적습니다(`partlyBlocked`).
- 조건이 없거나 늘 맞는 `Deny`만 막은 것으로 봅니다. 리전처럼 요청할 때 정해지는 조건이 붙었으면 위험을 그대로 두고 "조직 정책의 조건에 따라 막힐 수 있음"(`mayBeBlocked`)이라고 적습니다. `aws:PrincipalArn`, `aws:PrincipalAccount`, `aws:PrincipalOrgID`, `aws:PrincipalIsAWSService`는 사용자·Role마다 답이 정해지므로 바로 계산합니다. 값에 정책 변수(`${...}`)가 있으면 계산하지 않고 막힐 수 있다고만 적습니다.
- 관리 계정과 Service-Linked Role에는 적용하지 않습니다([AWS 문서](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_scps.html)).
- 신뢰 정책에 적힌 바깥 계정이나 외부 IdP가 들어오는 것을 RCP가 막는지는 계산하지 않습니다. 그 계정의 RCP에 `sts:AssumeRole` 같은 작업을 막는 `Deny`가 있으면 위험을 그대로 두고 막힐 수 있다고 적습니다.
- 한 계정에 걸리는 정책을 하나라도 읽지 못하면 그 계정에는 아무것도 반영하지 않습니다. 읽었어도 계산하다 실패하면 모든 계정에 반영하지 않습니다. 이때와 `--org-profile`을 주지 않았을 때는 화면 위쪽에 "SCP 확인 못 함"이 나옵니다.
- 점검할 때마다 조직 정책 없이 한 번, 늘 막는 것만 넣고 한 번, 조건부 정책이 있으면 모두 넣고 한 번 더 계산합니다. AWS API를 더 호출하지는 않습니다.
- RCP는 그 리소스가 있는 계정의 정책이 적용됩니다. 도구는 리소스 정책을 읽지 않으므로, 점검하지 않은 계정의 버킷을 읽는 길은 RCP가 있어도 없어도 나오지 않습니다.

## 3. 연결 찾기

EC2·Lambda·ECS·EKS에 붙은 Role과 계정 간 경로를 포함해 권한이 이어지는 연결을 찾습니다.

- **assume**: 신뢰 정책과 호출하는 쪽 권한이 둘 다 허용할 때만 연결합니다.
- **PassRole**: 호출하는 쪽이 그 Role을 `iam:PassRole`할 수 있고, Role의 신뢰 정책이 그 서비스를 허용하고, 서비스를 실행하는 작업(예: CloudFormation이면 `cloudformation:CreateStack`)도 허용될 때만 연결합니다. `iam:PassedToService` 조건도 확인합니다. 서비스 19종에 필요한 작업은 `routes.mjs`에 있습니다. 도구가 조회하지 않는 리소스(Batch 작업 대기열, ECS 작업 정의, 다른 Role 등)가 이미 있어야 하거나 필요한 작업에 조건이 붙어 있으면 "조건이 맞을 때만"으로 표시합니다. 단, ECS 클러스터는 있다고 봅니다.
- **IAM 변경**: 다른 Role의 신뢰 정책을 바꾸거나(`iam:UpdateAssumeRolePolicy`) 다른 사용자의 액세스 키·비밀번호를 만들 수 있으면(`iam:CreateAccessKey`, `iam:CreateLoginProfile`, `iam:UpdateLoginProfile`) 그 주체로 넘어갈 수 있다고 봅니다. 비밀번호가 이미 있는지는 읽지 않으므로 비밀번호 쪽은 "조건이 맞을 때만"으로 표시합니다.
- **돌고 있는 컴퓨트**: EC2에 SSM(`ssm:SendCommand`, `ssm:StartSession`)이나 EC2 Instance Connect(`ec2-instance-connect:SendSSHPublicKey`)로 들어가거나, 다음에 켜질 때 실행되는 사용자 데이터를 바꾸거나(`ec2:ModifyInstanceAttribute`), CodeDeploy로 배포하거나(`codedeploy:CreateDeployment`와 `RegisterApplicationRevision`), Lambda 코드를 바꾸거나(`lambda:UpdateFunctionCode`), ECS 컨테이너에서 명령을 실행하면(`ecs:ExecuteCommand`) 그 컴퓨트의 Role을 얻습니다. 실제로 읽은 컴퓨트만 연결합니다. SSM 에이전트와 ECS Exec이 켜져 있는지, SSH 포트가 열려 있는지, 인스턴스가 중지됐다가 다시 시작되는지, CodeDeploy가 어느 서버에 배포하는지는 읽지 않으므로 "조건이 맞을 때만"입니다. Lambda는 바꾼 함수를 직접 실행하거나(`lambda:InvokeFunction`) 다른 계정이 실행하게 허용할 수도 있을 때(`lambda:AddPermission`)만 조건 없는 길로 봅니다.
- **조회하지 않는 리소스**: 이미 있는 CloudFormation 스택, CodeBuild 프로젝트, SageMaker 노트북, Step Functions 상태 머신, App Runner 서비스, Glue 개발 엔드포인트, Batch 작업, EC2 시작 템플릿, Bedrock AgentCore 리소스를 바꾸거나 실행하면 PassRole 없이도 그 Role을 얻습니다. 각각 어떤 Role을 쓰는지는 읽지 않으므로, 그 서비스를 신뢰하는 같은 계정의 Role을 모두 "조건이 맞을 때만"으로 연결합니다.
- **자신을 관리자로 바꾸기**: 자기 자신이나 위 연결로 넘어갈 수 있는 사용자·Role의 정책을 바꿀 수 있으면 관리자가 될 수 있다고 봅니다. 새 사용자·Role을 만들고 정책을 붙일 수 있을 때도 같습니다.
- **관리자까지의 경로**: 위 연결을 따라 관리자 권한이 있는 Role까지 가장 짧은 길을 찾습니다(BFS). 조건 없는 길을 먼저 찾고, 없으면 조건이 붙은 길을 "조건이 맞을 때만"으로 표시합니다.

### 무엇부터 고칠까

관리자까지 가는 경로를 모아, 한 곳을 고치면 가장 많이 끊기는 곳을 차례로 3개까지 찾습니다(`fixes.mjs`, `findings.json`의 `fixFirst`).

- **경로**: 시작하는 곳마다 하나로 셉니다. 아직 관리자가 아닌데 다른 사용자·Role을 거쳐 관리자가 될 수 있는 주체와, 신뢰 정책이 외부에 조건 없이 열린 Role로 들어오는 외부 주체입니다. 그래서 외부에 열린 Role에서는 경로가 둘일 수 있습니다.
- **고칠 곳**: Role의 신뢰 정책이나 사용자·Role의 권한입니다. 처음부터 관리자인 주체의 권한을 줄이라고는 하지 않습니다. 같은 계정의 신뢰 정책이 어떤 주체를 직접 적어 두었으면 그 주체에 assume 권한이 없어도 Role을 assume할 수 있으므로 신뢰 정책만 고칠 곳으로 봅니다. 그곳을 지나는 연결을 모두 빼고 경로를 다시 계산합니다. 조건이 맞을 때만 되는 길로라도 돌아갈 수 있으면 끊긴 것으로 세지 않습니다.
- **순서**: 외부에서 시작하는 경로를 많이 끊는 곳이 먼저이고, 그다음은 끊기는 경로 수입니다. 두 번째부터는 앞의 것을 고친 뒤에 남은 경로로 다시 셉니다.
- 권한을 줄이라고 할 때 적는 작업은 연결마다 하나씩만 고른 예입니다. 같은 대상으로 이어지는 다른 작업도 있을 수 있으니, 고친 뒤에 다시 점검하세요.

### 공개된 경로와 비교

`npm run coverage`는 [pathfinding.cloud](https://github.com/DataDog/pathfinding.cloud)에 있는 AWS 경로 93개 가운데 몇 개를 찾는지 셉니다. 경로마다 필요한 권한만 가진 사용자나 Role을 하나씩, 서비스마다 관리자 Role을 하나씩 둔 가상 계정으로 실제 도구를 돌립니다. 네트워크는 쓰지 않습니다. 점수가 떨어지면 `npm test`가 실패합니다.

| 결과 | 경로 | 뜻 |
| --- | --- | --- |
| 조건 없이 찾음 | 56개 | 적힌 권한이면 된다고 봄. ECS 클러스터가 있는지, 대상 사용자에게 비밀번호가 이미 있는지는 따지지 않음 |
| 조건이 맞을 때만 | 37개 | 도구가 조회하지 않는 리소스나 설정도 맞아야 함. 예: 어떤 CodeBuild 프로젝트가 그 관리자 Role을 쓰고 있어야 함 |
| 제외 | 0개 | |
| 놓침 | 0개 | |

- 이 점수는 93개만 잰 것입니다. 관리자가 되는 모든 길을 찾는다는 뜻이 아닙니다.
- 경로 ID, 필요한 권한, 서비스만 `tools/pathfinding/paths.json`에 옮겼습니다(Apache-2.0, 2026-12-31에 가져옴).
- 두 경로는 출처와 AWS 문서가 달라서 AWS 문서를 따랐습니다. `batch-001`의 Role은 `batch.amazonaws.com`이 아니라 `ecs-tasks.amazonaws.com`을([AWS Batch](https://docs.aws.amazon.com/service-authorization/latest/reference/list_batch.html)), `gamelift-001`의 Role은 `ec2.amazonaws.com`이 아니라 `gamelift.amazonaws.com`을([GameLift Servers](https://docs.aws.amazon.com/gameliftservers/latest/developerguide/setting-up-role.html)) 신뢰해야 합니다.
- `cloudformation-003`과 `cloudformation-004`는 StackSet에 넘기는 관리 Role을 봅니다. 그 Role이 어떤 실행 Role로 들어가는지는 assume 연결로 찾습니다.

## 4. 위험도 판정

관리자급 권한은 외부에서 조건 없이 들어올 수 있거나 컴퓨트에 붙어 있으면 `즉시 확인`으로 올립니다. 기준은 코드의 `analyze.mjs`에, 이름과 설명은 `text.json`에 있습니다.

| 위험도 | 기준 |
| --- | --- |
| 즉시 확인 | 관리자급 권한(관리자, 조건이 맞을 때 관리자, 거의 모든 권한, IAM 정책 무제한 변경, 자신을 관리자로 바꿀 수 있음, PassRole 무제한)이나 관리자로 가는 경로가 있으면서 컴퓨트에 붙어 있거나 외부에서 조건 없이 assume 가능<br>신뢰 정책의 `Principal`이 `*`이고 조건 없음 (조건이 있으면 `확인 권장`)<br>GitHub Actions나 여러 고객이 함께 쓰는 외부 IdP(GitLab, Terraform Cloud 등)의 신뢰 정책이 조직을 제한하지 않음<br>EKS 클러스터의 모든 파드가 assume할 수 있고 관리자급 권한이 있음<br>조건 없이 데이터를 전부 읽을 수 있으면서 컴퓨트에 붙어 있거나 외부에서 조건 없이 assume 가능<br>정책 내용을 읽지 못함 |
| 확인 권장 | 위의 관리자급 권한이나 경로가 있지만 컴퓨트·외부 연결은 없음<br>시크릿이나 SSM 파라미터를 대상 제한 없이 읽음<br>데이터를 전부 읽을 수 있지만 컴퓨트·외부 연결은 없음<br>설정에 적힌 비밀값을 읽을 수 있으면서 컴퓨트에 붙어 있거나 외부에서 조건 없이 assume 가능<br>외부 계정이 조건 없이 assume 가능<br>EKS 클러스터의 모든 파드가 assume 가능 |
| 추후 확인 | 설정에 적힌 비밀값을 읽을 수 있지만 컴퓨트·외부 연결은 없음<br>외부 계정이 조건부로 assume 가능 (관리자급 권한이 있으면 `확인 권장`)<br>5개 이상 주체가 assume 가능 (관리자급 권한이 있으면 `확인 권장`)<br>90일 넘게 미사용(IAM의 `RoleLastUsed` 기준) |
| 탐지 없음 | 위 기준에 걸리지 않음(안전하다는 뜻은 아님) |

### 데이터를 읽는 권한

`ReadOnlyAccess` 같은 정책 이름이 아니라 대상 제한 없이 허용된 작업으로 봅니다. 조건이 붙어 있으면 "조건이 맞을 때만"으로 나옵니다.

| 판정 | 작업 |
| --- | --- |
| 데이터 전체 내려받기 | `s3:GetObject`, `s3:GetObjectVersion`, `dynamodb:Scan`·`Query`·`GetItem`·`BatchGetItem`·`PartiQLSelect`, `sqs:ReceiveMessage`, `logs:GetLogEvents`·`FilterLogEvents`, `logs:StartQuery`와 `GetQueryResults` 둘 다 |
| 설정에 적힌 비밀값 읽기 | `lambda:ListFunctions`·`GetFunction`·`GetFunctionConfiguration`·`ListVersionsByFunction`, `ecs:DescribeTaskDefinition`, `ec2:DescribeInstanceAttribute`·`DescribeLaunchTemplateVersions`·`GetLaunchTemplateData`, `codebuild:BatchGetProjects` |

- `ViewOnlyAccess`와 `SecurityAudit`도 "설정에 적힌 비밀값 읽기"에 걸립니다. 환경변수나 사용자 데이터에 비밀번호를 적어 두었다면 같이 보이기 때문입니다.
- `s3:GetObject`만 막은 Role은 버전 ID를 붙이면 `s3:GetObjectVersion`만으로 내려받을 수 있습니다([GetObject API 문서](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObject.html)). 이때는 "GetObject만 막혀 있고 버전 지정 다운로드는 가능"으로 나옵니다.
- 버킷 쪽 ARN(`arn:aws:s3:::*`)만 막으면 S3 액세스 포인트로는 읽을 수 있을지 모릅니다. 액세스 포인트가 있는지는 읽지 않으므로 "조건이 맞을 때만"으로 나옵니다.
- 표에 없는 작업으로 읽는 길은 찾지 않습니다.
- 버킷 정책과 KMS 키 정책은 읽지 않습니다. 거기서 막혀 있으면 실제로는 내려받지 못할 수 있습니다.

### 이 권한이 뚫리면

고른 사용자·Role의 권한으로 할 수 있는 일을 다섯 묶음으로 보여 줍니다. 위험도에는 영향을 주지 않습니다.

| 묶음 | 보는 것 |
| --- | --- |
| 데이터 유출 | 위 표의 작업, 시크릿·SSM 파라미터 읽기, 스냅샷 외부 공유(`ec2:ModifySnapshotAttribute`, `rds:ModifyDBSnapshotAttribute`) |
| 다른 권한 얻기 | 관리자까지의 경로, 넘어갈 수 있는 사용자·Role |
| 계속 남아 있기 | `iam:CreateAccessKey`·`CreateUser`·`CreateLoginProfile`·`UpdateLoginProfile`·`UpdateAssumeRolePolicy` |
| 흔적 지우기 | `cloudtrail:StopLogging`·`DeleteTrail`·`PutEventSelectors`, `guardduty:DeleteDetector`, `config:StopConfigurationRecorder` |
| 삭제·비용 | `s3:DeleteObject`·`DeleteObjectVersion`, `kms:ScheduleKeyDeletion`, `ec2:RunInstances`, `bedrock:InvokeModel` |

- 버킷 하나처럼 대상이 좁아도 `가능`이고 "일부 대상만"이라고 적습니다. `조건부`는 정책에 조건이 있거나 읽지 않은 설정에 달린 것입니다.
- `kms:ScheduleKeyDeletion`은 KMS 키 정책도 허용해야 하는데 키 정책은 읽지 않으므로 `조건부`입니다.
- 정책 내용, 컴퓨트, 다른 계정을 읽지 못해 답할 수 없으면 `불가`가 아니라 `모름`입니다.
- `불가`는 표에 있는 작업이 없다는 뜻입니다. 다른 방법까지 없다는 뜻은 아닙니다.

### 액세스 키

| 대상 | 읽는 API | 위험도 |
| --- | --- | --- |
| 만든 지 90일이 넘은 활성 키 | `iam:ListAccessKeys`, `iam:GetAccessKeyLastUsed` | `확인 권장` |
| 루트 사용자의 액세스 키나 서명 인증서 | `iam:GetAccountSummary` | `즉시 확인` |

- 90일은 AWS Security Hub의 [IAM.3](https://docs.aws.amazon.com/securityhub/latest/userguide/iam-controls.html) 기준입니다.
- 비활성 키는 위험으로 세지 않고 목록에만 보여 줍니다. 루트는 비활성 키만 있어도 걸립니다. AWS가 있고 없음만 알려 주기 때문입니다.
- `사용 기록 없음`은 2015년 4월 22일 뒤로 쓴 적이 없다는 뜻입니다.
- 자격 증명 보고서를 쓰지 않은 이유: 최대 4시간 전 내용이고, 키를 끄는 명령에 필요한 키 ID가 없습니다.
- 권한이 없으면 그 부분만 `조회 실패`로 나옵니다.

### OIDC 신뢰 정책

제공자마다 필요한 조건은 [AWS 표](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_providers_oidc_secure-by-default.html)를 따릅니다. AWS는 신뢰 정책을 새로 만들거나 고칠 때만 이 조건을 확인하므로 옛 Role에는 빠져 있을 수 있습니다. 조건이 있어도 값이 조직을 정하지 않으면 걸립니다.

| 제공자 | 걸리는 예 | 걸리지 않는 예 |
| --- | --- | --- |
| EKS IRSA | `sub` 없음, `system:serviceaccount:*` | `system:serviceaccount:payments:*` |
| GitHub Actions | `sub` 없음, `repo:*`, `repo:acme*` | `repo:acme/*`, `job_workflow_ref`가 `acme/…` |
| GitLab, Terraform Cloud 등 | `sub`(제공자에 따라 `aud`) 없음, `organization:*` | `organization:acme:*` |

## 5. 지난 점검과 비교

위험 항목마다 고유 ID(기준 + 사용자·Role + 근거)를 만들어 지난 점검과 비교하고 신규 위험과 해소된 위험을 보여 줍니다. 이번에 읽지 못한 계정은 비교에서 뺍니다. 못 읽은 항목이 "해소"로 보이면 안 되기 때문입니다. ID에는 번역하는 글자를 넣지 않아 언어를 바꿔도 비교됩니다. 한국어만 있던 때의 결과도 지금 이름으로 바꿔 비교합니다.

## 6. 조치 명령

위험이 있는 사용자·Role마다 bash와 zsh에 붙여 넣을 명령을 만듭니다. 도구는 실행하지 않습니다. `findings.json`의 `commands`에도 ARN별로 같은 명령이 있고 `reversible`이 되돌릴 수 있는지를 알려 줍니다.

- **멈추기**: AWS 관리형 정책 `AWSDenyAll`을 붙여 모든 작업을 막습니다. 되돌리는 명령이 바로 아래에 있습니다.
- **액세스 키 끄기**: 활성 키마다 `Inactive`로 바꾸는 명령과 다시 켜는 명령이 있습니다. 키 ID 전체가 들어가므로 접어 둡니다.
- **지우기**: 현재 설정을 파일로 저장 → 정책 떼기 → 인스턴스 프로파일과 그룹에서 빼기 → 삭제 순서입니다. 저장한 파일에 그 Role이 들어 있는지 확인한 뒤에만 넘어갑니다. 마지막 삭제가 실패하면 `AWSDenyAll`을 붙여 멈춘 상태로 둡니다.
- 모든 명령은 프로필의 계정 번호를 먼저 확인하고, 앞이 실패하면 뒤를 실행하지 않습니다.
- 컴퓨트에 붙어 있거나 최근 7일에 쓰였으면 "지금 쓰는 중"이라고 적습니다. 그런 흔적은 없지만 읽지 못한 컴퓨트나 CloudTrail 기록이 있으면 다 확인하지 못했다고 적습니다. 사용자는 콘솔 로그인 기록을 읽지 않으므로 최근 7일에 쓴 키가 없으면 늘 그렇게 적습니다. 점검을 돌린 프로필의 Role이면 스스로 되돌릴 수 없다고 적습니다.
- Service-Linked Role과 IAM Identity Center가 만든 Role(`/aws-reserved/`), 루트 사용자에는 만들지 않습니다.
- 이름이 IAM 규칙(영문, 숫자, `_+=,.@-`)과 다르면 만들지 않습니다.
- 사용자를 지울 때 액세스 키도 함께 지웁니다. MFA 기기, SSH 키, 인증서, 서비스별 자격 증명(Git, Bedrock API 키)은 읽지 않으므로 남아 있으면 마지막 명령이 실패합니다.

![web-server Role의 조치 명령](img/commands.png)

## 틀리지 않으려고 정한 것

- **정책 내용을 못 읽으면 `권한 계산 불가`(`즉시 확인`)로 올립니다**: 권한 없음으로 처리하지 않습니다. 실제로 읽는 도중에 Role이 삭제되어 "위험 없음"으로 나온 적이 있어 넣었습니다.
- **조건이 붙은 관리자 권한도 표시합니다**: `Action: *`에 MFA나 리전 조건이 붙으면 "조건이 맞을 때 관리자"로 나옵니다. "탐지 없음"으로 숨기지 않습니다.
- **빈 조건(`"Condition": {}`)은 조건이 없는 것과 같게 봅니다**: 실제로 빈 조건을 "조건부"로 잘못 판정한 적이 있어 고쳤습니다. 권한 계산 불가와 빈 조건 모두 자동 테스트가 있습니다.
- **저장한 계정을 다시 읽지 못하면 결과를 내지 않고 멈춥니다**: 계정이 빠지면 다른 계정에서 들어오는 경로를 놓칩니다. 리눅스에서 출력 경로에 대문자가 있을 때 실제로 그런 적이 있어 고쳤습니다.
- **AWS 정책 시뮬레이터로 검증했습니다**: 실제 계정 하나에서 2,052건을 비교했을 때 "못 한다"고 했는데 실제로는 되는 경우는 0건이었습니다. "된다"고 했는데 안 되는 11건은 쓸 수 없는 리소스·작업 조합을 걸러내도록 고쳤고, 이후 다른 표본 479건에서는 1건이었습니다. 조건이 붙은 권한은 비교에서 빼고 "조건이 맞을 때만"으로 표시합니다. 권한 계산만 잰 수치이고 위험 판정을 잰 것이 아닙니다. 누구나 같은 방식으로 비교해 볼 수 있는 `npm run compare`(`tools/compare.mjs`)가 생기기 전의 수치입니다.
- **모든 사용자를 저장한 뒤에 계산을 시작합니다**: 저장 라이브러리가 사용자를 다 저장하기 전에 끝났다고 알려서, 그룹에서 관리자 권한을 받은 사용자가 위험 없음으로 나올 수 있었습니다. 고쳤고 자동 테스트가 있습니다.

## 필요한 권한

계정마다 필요한 권한입니다. IAM 조회 권한만 필수이며, 나머지 권한이 없으면 그 부분만 `조회 실패`로 나옵니다. `sts:GetCallerIdentity`는 별도 권한이 필요 없습니다.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "iam:GetAccountAuthorizationDetails",
        "iam:ListAccountAliases",
        "iam:ListPolicies",
        "iam:GetPolicyVersion",
        "iam:ListAccessKeys",
        "iam:GetAccessKeyLastUsed",
        "iam:GetAccountSummary",
        "ec2:DescribeInstances",
        "cloudtrail:LookupEvents",
        "config:DescribeConfigurationRecorderStatus",
        "config:DescribeConfigurationRecorders",
        "config:SelectResourceConfig",
        "eks:ListClusters",
        "eks:ListPodIdentityAssociations",
        "eks:DescribePodIdentityAssociation"
      ],
      "Resource": "*"
    }
  ]
}
```

`--org-profile`로 주는 프로필에는 아래 권한이 더 필요합니다. 다른 프로필에는 필요 없습니다.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "organizations:DescribeOrganization",
        "organizations:ListRoots",
        "organizations:ListParents",
        "organizations:ListPoliciesForTarget",
        "organizations:DescribePolicy"
      ],
      "Resource": "*"
    }
  ]
}
```

## 코드 위치

| 경로 | 역할 |
| --- | --- |
| `iam-lanternfish.mjs` | 읽기, 파일 쓰기(`map.html`, `findings.json`, `map.json`, `summary.md`), 종료 코드 |
| `analyze.mjs` | 연결 찾기, 경로 탐색, 위험도 판정 |
| `permissions.mjs` | 사용자·Role 하나가 무엇을 어디에 어떤 조건으로 할 수 있는지 계산 |
| `organization.mjs` | 조직 정책(SCP·RCP)을 읽어 `iam-lens`가 읽을 수 있게 저장 |
| `commands.mjs` | 조치 명령을 글자로 만들기 |
| `exposure.mjs` | 권한이 뚫렸을 때 무엇이 새어 나가는지 판정 |
| `fixes.mjs` | 한 곳을 고치면 경로가 몇 개 끊기는지 계산 |
| `store.mjs` | `iam-lens`가 읽을 수 있게 IAM 데이터를 저장 |
| `summary.mjs` | 짧은 요약(`summary.md`)을 만듦. 계정 번호와 키 ID를 가립니다 |
| `routes.mjs` | 어떤 작업으로 AWS 서비스의 Role을 얻는지 |
| `trust.mjs` | OIDC 신뢰 정책 판정 |
| `text.json`, `text.mjs` | 화면·터미널·결과 파일의 모든 문구(한국어·영어). 한쪽이 빠지면 테스트가 실패합니다. |
| `view.html` | 화면 틀. 여기에 데이터를 넣어 `map.html`을 만듭니다. |
| `demo/` | 가상 회사 데이터와 가짜 `aws` CLI. README 첫 그림은 `demo/picture.mjs`가 예시 결과로 그립니다 |
| `demo/install-check.mjs` | npm으로 설치한 것처럼 빈 폴더에 넣고 끝까지 도는지 확인 (`npm run test:install`) |
| `tools/compare.mjs` | 권한 계산을 AWS 정책 시뮬레이터와 비교 (`npm run compare`). 설치되는 도구에는 들어가지 않습니다. |
| `tools/pack.mjs` | npm에 올릴 패키지를 만듦 (`npm run pack`). 라이브러리에서 실제로 쓰는 파일만 `lib/`에 담아 AWS SDK를 뺍니다. |
| `tools/coverage.mjs`, `tools/pathfinding/` | 공개된 경로를 얼마나 찾는지 셈 (`npm run coverage`). 경로 목록과 그 라이선스 |
| `test/` | 가상 회사로 실제 도구를 돌려 결과를 확인 |
