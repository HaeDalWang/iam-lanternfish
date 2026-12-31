# 백로그

`[duet]`이 붙은 항목은 클라우드 에이전트가 맡는다. 위에서부터 하나씩 하고, 앞 항목이 합쳐진 뒤 다음 항목을 시작한다. 같은 파일(`iam-lanternfish.mjs`, `rules.json`, `view.html`)을 고치기 때문이다.

## 모든 항목에 적용

- `duet/<이름>` 브랜치에서 하고 PR을 연다. `main` 푸시와 머지는 하지 않는다.
- AWS 계정이 없다. `demo/acme.mjs`에 가상 데이터를 더하고 `npm test`로 확인한다. 실제 계정 번호, 회사 이름, 사람 이름을 넣지 않는다.
- AWS에는 읽기 명령만 보낸다. `lambda:ListFunctions`, `lambda:GetFunction*`, `ecs:DescribeTaskDefinition`, `ec2:DescribeInstanceAttribute`, `ssm:GetParameter*`, `secretsmanager:GetSecretValue`는 부르지 않는다. 응답에 비밀값이 담길 수 있다.
- 틀리게 "안전하다"고 하는 것이 가장 나쁜 오류다. 모르면 모른다고 표시한다.
- 새 판정마다 걸리는 예와 걸리지 않는 예를 하나씩 테스트에 넣는다.
- 새 의존성과 프레임워크를 넣지 않는다. 화면은 `DESIGN.md`를 따른다.
- 화면이 바뀌면 PR에 라이트·다크 캡처를 붙인다. 한국어 문구는 초안으로 두고 PR에 목록을 적는다. 합치기 전에 사람이 검사한다.
- 끝나면 한국어·영어 README와 동작 원리 문서, `npm run demo` 결과를 같이 고친다.

## 할 일

### [duet] 1. 관리자가 될 수 있는데 "탐지 없음"으로 나오는 것 고치기

틀리게 "안전하다"고 하는 오류라 가장 먼저 한다. 가상 회사에 아래 권한만 가진 Role을 넣고 돌리면 지금은 아무것도 걸리지 않는다.

| 권한 | 대상 |
| --- | --- |
| `iam:AttachRolePolicy`, `iam:PutRolePolicy` | `arn:aws:iam::111122223333:role/*` |
| `iam:PutRolePolicy` | 자기 자신의 ARN |
| `iam:CreateLoginProfile`, `iam:UpdateLoginProfile` | `*` |
| `iam:AttachGroupPolicy`, `iam:PutGroupPolicy` | `*` |
| `iam:SetDefaultPolicyVersion` | `*` |
| `iam:PassRole`, `lambda:CreateFunction`, `lambda:InvokeFunction` | `NotResource`로 버킷 하나만 제외 |
| `secretsmanager:GetSecretValue` | `arn:aws:secretsmanager:*:*:secret:*` |

원인은 `permissions()`와 `ESCALATE`에 있다.

- `Resource`가 정확히 `*`일 때만 센다. 그 계정의 같은 종류 리소스를 전부 가리키는 ARN도 `*`와 같게 본다.
- `NotResource`를 화면용 글자로 바꿔 버려서 뒤의 경로 계산에 쓰이지 않는다. 제외 목록에 완전히 덮이지 않는 대상은 허용된 것으로 계산한다.
- IAM을 바꾸는 작업이 8개뿐이다. [pathfinding.cloud](https://pathfinding.cloud)와 비교해 채우고, 넣지 않은 작업은 이유를 PR에 적는다.
- 대상이 좁아도 자기 자신이나 자기가 assume할 수 있는 Role의 정책을 바꿀 수 있으면 관리자가 될 수 있다.
- `Action: *`에 조건(MFA, 리전)이 붙은 Role은 관리자 표시가 아예 없다. "조건이 맞을 때 관리자"로 보여 준다.

README의 "못 한다고 틀린 경우 0건"은 권한 계산만 잰 수치다. 위험 판정을 잰 것이 아니라고 그 문단에 적는다.

끝난 기준: 위 표의 Role이 모두 걸린다. 자기 자신과 이어지지 않는 Role 하나만 바꿀 수 있는 Role, 시크릿 하나만 읽는 Role은 걸리지 않는다. 테스트가 둘 다 확인한다.

### [duet] 2. EKS와 OIDC 신뢰 정책

- **EKS IRSA**: Federated가 `oidc.eks.*`인 신뢰 정책에 `sub` 조건이 없거나 `system:serviceaccount:*`처럼 모든 네임스페이스를 가리키면 "클러스터의 모든 파드가 assume 가능"으로 올린다. 지금은 걸리지 않는다.
- IRSA Role은 컴퓨트에 붙은 것으로 본다. 신뢰 정책의 네임스페이스와 서비스 어카운트를 이름으로 쓴다.
- **EKS Pod Identity**: `pods.eks.amazonaws.com`을 신뢰하는 Role을 클러스터와 잇는다. 어떤 읽기 API로 Role을 알 수 있는지 AWS 문서로 확인하고 필요한 권한 목록을 고친다. 권한이 없으면 이 부분만 `조회 실패`로 나온다.
- **GitHub Actions**: 지금은 조건에 `:sub` 글자가 있는지만 본다. `repo:*`처럼 조직을 제한하지 않는 값도 올린다. `sub` 없이 `job_workflow_ref`로 제한한 것은 걸리지 않아야 한다.
- **GitLab, Terraform Cloud 등**: AWS가 [제공자마다 필요한 조건](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_providers_oidc_secure-by-default.html)을 표로 정해 두었다. 그 표대로 판정한다. AWS는 새로 만들거나 고치는 신뢰 정책만 막으므로 옛 Role에는 빠져 있을 수 있다.
- 이렇게 열려 있는 Role이 관리자급이면 `즉시 확인`이다.

끝난 기준: 제공자마다 조건이 없는 예, 와일드카드인 예, 제대로 제한한 예가 테스트에 있다. 제대로 제한한 것은 걸리지 않는다.

### [duet] 3. 처음 설치하는 사람이 막히는 곳

- npm으로 설치하면 `./node_modules/@actsecurity/iam-collect` 경로가 없어서 `ERR_MODULE_NOT_FOUND`로 멈춘다. 설치 위치와 관계없이 찾게 고치고 `bin`과 `files`를 넣는다. npm 배포는 사람이 한다.
- 캐시를 설치 폴더에 쓰지 않는다. 지금은 폴더 이름에 공백이나 한글이 있으면 `my%20...` 폴더가 따로 생긴다. 사용자 캐시 폴더로 옮긴다.
- `--help`를 넣는다. 지금은 오류 스택이 나온다. 모르는 옵션도 한 줄로 알린다.
- AWS CLI가 없으면 `spawn aws ENOENT` 대신 설치 안내를, 로그인이 만료되면 `aws sso login --profile <이름>`을 보여 준다.
- `--profiles "a, b"`와 `--regions "x, y"`의 공백을 지운다.
- CI에 macOS와 Windows를 더한다. Windows에서 안 되면 README에 지원하지 않는다고 적는다.

끝난 기준: `npm pack`으로 만든 파일을 공백이 든 빈 폴더에 설치해 데모 데이터로 끝까지 도는 것을 CI가 확인한다. 위 오류 문구도 테스트한다.

### [duet] 4. 영어 화면

3번까지 끝나면 한다. 이 뒤의 항목은 한국어와 영어 문구를 같이 넣는다.

- 화면, `rules.json`, 터미널 출력, `findings.json`의 문구를 한국어·영어로 둔다. 번역 파일 하나로 모으고 라이브러리는 쓰지 않는다.
- `--lang ko|en`으로 고르고, HTML 안에서도 바꿀 수 있게 한다. 결과 파일 하나에 두 언어를 같이 담는다.
- `severity` 같은 값이 언어에 따라 바뀌면 지난 점검과 비교가 깨진다. 값은 언어와 무관한 이름으로 바꾸고, 옛 결과와도 비교되게 한다.
- `<html lang>`도 같이 바뀐다.

끝난 기준: 한쪽에만 있는 문구가 있으면 테스트가 실패한다. 한국어로 만든 결과와 영어로 만든 결과를 비교해도 신규·해소가 0이다. 영어 README가 영어 캡처를 쓴다.

### [duet] 5. AWS Config가 Lambda·ECS를 기록하지 않으면 알리기

지금은 Config 기록이 켜져 있는지만 본다. 일부 리소스 유형만 기록하는 계정은 Lambda와 ECS가 0개로 나오고 `조회 실패`에도 없다. 읽지 못한 것을 숨기지 않는다는 약속이 깨진다.

- `config:DescribeConfigurationRecorders`의 기록 대상에 `AWS::Lambda::Function`과 `AWS::ECS::TaskDefinition`이 있는지 본다. 모든 유형, 고른 유형만, 일부 제외 세 방식을 모두 다룬다.
- 빠진 유형은 리전마다 `조회 실패`로 보여 준다.
- 필요한 권한 목록을 고친다. 권한이 없으면 "기록 대상을 확인하지 못함"으로 나온다.

끝난 기준: 세 방식과 권한 없음을 테스트한다. 실제로 0개인 계정은 `조회 실패`가 나오지 않는다.

### [duet] 6. 남이 확인하고 기여할 수 있게

- **비교 스크립트**: README의 AWS 정책 시뮬레이터 비교를 누구나 다시 해 볼 수 있게 스크립트를 넣는다. 읽기 명령만 쓰고 결과에는 건수와 가린 ARN만 남긴다. 실제 계정에서는 사람이 돌린다. 옛 수치는 이 스크립트로 잰 것이 아니라고 적는다.
- **`CONTRIBUTING.md`**: 영어로 쓴다. 데모로 시험하는 법, 새 판정에 필요한 테스트, 실제 계정 결과를 올리지 말라는 안내를 넣는다.
- **이슈 양식**: "위험한데 안 걸림"과 "안 위험한데 걸림" 두 가지. 앞의 것은 `SECURITY.md`대로 비공개 신고로 보낸다.
- **`dependabot.yml`**: npm과 GitHub Actions. `iam-data`가 낡으면 새 AWS 작업을 모르게 된다.

사람이 할 일: Dependabot 알림 켜기, 첫 릴리스 태그, 외부 사람이 맡을 만한 일을 GitHub 이슈로 옮기기.

끝난 기준: 비교 스크립트가 가짜 `aws`로 테스트된다. 처음 보는 사람이 `CONTRIBUTING.md`만 보고 새 판정 하나를 테스트까지 만들 수 있다.

### [duet] 7. 파일·데이터를 빼낼 수 있는 권한 표시

지금은 S3 읽기 판정이 없다. `ReadOnlyAccess`는 SSM 파라미터 때문에만 걸리고, `AmazonS3ReadOnlyAccess`만 붙은 Role은 이 이유로는 걸리지 않는다.

정책 이름이 아니라 허용된 작업으로 판정하고, 기준을 둘로 나눈다.

- **바로 내려받음**: 대상 제한 없는 `s3:GetObject`, `s3:GetObjectVersion`, `dynamodb:Scan`·`Query`·`GetItem`, `sqs:ReceiveMessage`, `logs:GetLogEvents`·`FilterLogEvents`
- **설정에 적힌 비밀값을 읽음**: `lambda:ListFunctions`·`GetFunction`·`GetFunctionConfiguration`, `ecs:DescribeTaskDefinition`, `ec2:DescribeInstanceAttribute`·`DescribeLaunchTemplateVersions`, `codebuild:BatchGetProjects`. `ViewOnlyAccess`와 `SecurityAudit`도 여기에 걸려야 한다.

주의할 것:

- `s3:GetObject`만 Deny해도 버전 ID를 붙인 다운로드는 `s3:GetObjectVersion`으로 된다([GetObject API 문서](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObject.html)). 이 경우 "GetObject만 막혀 있고 버전 지정 다운로드는 가능"이라고 보여 준다.
- 버킷 정책과 KMS 키 정책은 반영하지 않으므로 그 한계를 근거 옆에 적는다.
- 외부에서 조건 없이 assume할 수 있거나 컴퓨트에 붙어 있으면 위험도를 올린다. 작업 이름만으로 `즉시 확인`을 주지 않는다. 전부 빨간색이면 판단할 수 없다.

끝난 기준: 가상 회사에 `ReadOnlyAccess`, `ViewOnlyAccess`, `ReadOnlyAccess` + `s3:GetObject` Deny인 Role이 있고 셋이 서로 다르게 나온다. 버킷 하나만 읽는 Role은 걸리지 않는다. 핵심 질문에 "누가 S3 파일을 전부 내려받을 수 있나?"가 있다.

### [duet] 8. "이 권한이 뚫리면 어디까지 되나"를 지도에 표시

사용자나 Role을 고르면 침해 때 할 수 있는 일을 묶음으로 보여 준다. 침해 대응 중에 가장 먼저 묻는 질문이다.

- **데이터 유출**: 7번의 결과. 스냅샷 외부 공유(`ec2:ModifySnapshotAttribute`, `rds:ModifyDBSnapshotAttribute`)도 넣는다.
- **다른 권한 얻기**: 지금의 관리자 경로에 이미 돌고 있는 컴퓨트를 이용하는 길을 더한다. `ssm:SendCommand`·`ssm:StartSession`(EC2), `lambda:UpdateFunctionCode`(Lambda), `ecs:ExecuteCommand`(ECS)로 그 컴퓨트의 Role을 얻는다. 실제로 붙어 있는 컴퓨트를 읽었을 때만 연결한다. SSM 에이전트나 ECS Exec 설정을 확인하지 못했으면 "조건이 맞을 때만"으로 표시한다.
- **계속 남아 있기**: `iam:CreateAccessKey`, `iam:CreateUser`, `iam:CreateLoginProfile`, `iam:UpdateLoginProfile`, `iam:UpdateAssumeRolePolicy`
- **흔적 지우기**: `cloudtrail:StopLogging`·`DeleteTrail`·`PutEventSelectors`, `guardduty:DeleteDetector`, `config:StopConfigurationRecorder`
- **삭제·비용**: `s3:DeleteObject`·`DeleteObjectVersion`, `kms:ScheduleKeyDeletion`, `ec2:RunInstances`, `bedrock:InvokeModel`

끝난 기준: 고른 항목의 오른쪽 칸에 묶음 5개가 가능·조건부·불가로 나온다. 핵심 질문에 "외부에서 들어온 사람이 어디까지 갈 수 있나?"가 있다. 조회 실패한 부분은 "불가"가 아니라 "모름"으로 나온다.

### [duet] 9. 조치 명령 복사

위험 항목마다 바로 붙여 넣을 수 있는 AWS CLI 명령을 보여 준다. **도구는 명령을 실행하지 않는다.** 읽기 전용이라는 약속은 그대로다.

- **먼저 중지(되돌릴 수 있음)**: 사용자·Role에 `AWSDenyAll` 붙이기, 액세스 키 `Inactive`로 바꾸기. 되돌리는 명령을 바로 옆에 둔다.
- **그다음 삭제(되돌릴 수 없음)**: 접어 둔다. 순서는 현재 설정을 파일로 백업 → 정책 떼기 → 인스턴스 프로파일에서 빼기 → 삭제다. 백업이 실패하면 다음 명령으로 넘어가지 않게 만든다.
- 명령마다 그 계정을 읽은 `--profile`을 넣고, 실행 전에 계정 번호가 맞는지 확인하는 줄을 앞에 둔다.
- 컴퓨트에 붙어 있거나 최근 7일에 assume된 Role은 "지금 쓰는 중"이라고 명령 위에 적는다.
- Service-Linked Role에는 명령을 내지 않는다.
- 이름과 ARN은 셸에서 안전하게 작은따옴표로 감싼다. IAM 이름 규칙에 맞지 않는 값이면 명령을 만들지 않는다.
- 파일로 연 화면(`file://`)에서 클립보드가 막히면 글자를 선택해 준다.
- `findings.json`에도 같은 명령을 넣는다. 되돌릴 수 있는지를 함께 적는다.

끝난 기준: 사용자, Role, 컴퓨트에 붙은 Role, Service-Linked Role의 명령을 테스트가 글자 그대로 비교한다. 따옴표·`;`·`$( )`가 든 이름으로 명령이 만들어지지 않는 것도 테스트한다.

### [duet] 10. 액세스 키 나이 표시

- 활성 키마다 나이와 마지막 사용일을 보여 준다. IAM 자격 증명 보고서를 쓸지 `iam:ListAccessKeys` + `iam:GetAccessKeyLastUsed`를 쓸지는 AWS 문서로 비교하고 PR에 이유를 적는다. 자격 증명 보고서는 `iam:GenerateCredentialReport`를 불러야 한다.
- 키 ID는 뒤 4자리만 화면에 둔다. 9번 명령에는 전체 ID가 필요하므로 결과 파일에 담기는 것을 README의 결과물 주의에 적는다.
- 기본 기준은 90일이고 근거를 코드 한 줄에 적는다. 루트 사용자의 키가 있으면 `즉시 확인`이다.
- 필요한 권한 목록을 고친다. 권한이 없으면 이 부분만 `조회 실패`로 나온다.

끝난 기준: 오래된 키, 새 키, 비활성 키, 권한 없음이 각각 다르게 나온다.

### [duet] 11. 여러 계정 프로필 다듬기

여러 프로필은 이미 된다(`--profiles a,b`). 계정을 넘는 경로도 이어진다. 다듬을 것은 아래다.

- **버그**: 같은 계정을 가리키는 프로필을 둘 넣으면 사용자·Role과 위험이 두 번 나온다. `--profiles acme-prod,acme-prod`로 재현된다. 계정 번호로 하나만 남기고 무엇을 건너뛰었는지 알린다.
- 프로필 하나가 로그인 만료로 실패해도 나머지는 계속한다. 끝에 어느 프로필이 왜 실패했는지 한 줄씩 보여 준다.
- 화면의 계정 선택에 별칭과 계정 번호를 같이 보여 준다.
- README 빠른 시작에 여러 계정 예시를 넣는다.

끝난 기준: 중복 프로필, 하나만 실패, 전부 실패를 테스트한다.
