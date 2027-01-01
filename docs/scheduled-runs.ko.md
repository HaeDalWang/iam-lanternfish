# 정해진 시간에 자동으로 돌리기

`--fail-on`을 주면 종료 코드만 보고 통과인지 아닌지 알 수 있습니다.

[English](scheduled-runs.md) · [README](../README.ko.md)

## 종료 코드

| 코드 | 뜻 |
| --- | --- |
| 0 | 통과. 해당하는 위험이 없고 모두 읽음 |
| 1 | 점검을 돌리지 못함. 로그인이 안 됐거나 옵션이 잘못됨 |
| 2 | 해당하는 위험이 있음 |
| 3 | 해당하는 위험은 없지만 읽지 못한 것이 있음. 통과가 아닙니다 |

2와 3은 `--fail-on`을 줄 때만 나옵니다. 위험도 있고 읽지 못한 것도 있으면 2입니다.

| 값 | 2로 끝나는 때 |
| --- | --- |
| `high`, `medium`, `low` | 그 위험도 이상이 하나라도 있을 때 |
| `new-high`, `new-medium`, `new-low` | 그 위험도 이상 중에 지난 점검에 없던 것이 있을 때 |

- 지난 점검은 `--out` 폴더에 있는 가장 최근 결과입니다. 없으면 모두 새 위험으로 봅니다.
- 지난번보다 위험도가 올라간 것, 지난번에 읽지 않은 계정의 위험, 조직 정책이 느슨해져 생긴 위험도 새 위험입니다.
- **`new-`는 한 번만 알립니다.** 고치지 않아도 다음 점검부터는 통과합니다. 남은 위험까지 막으려면 `high`를 쓰세요.

읽지 못한 것이 늘 있는 계정은 계속 3으로 끝납니다. AWS Config를 켜지 않은 리전이 흔한 이유입니다. `summary.md`의 `조회 실패`를 보고 권한을 주거나 그 리전을 `--regions`에서 빼세요. **빼면 그 리전의 EC2·Lambda·ECS·EKS에 붙은 Role과 CloudTrail 기록을 아예 보지 않습니다.** 리소스가 없는 리전만 빼세요.

## 요약 파일

`out/<실행 시각>/summary.md`에는 신규, 해소, 조회 실패, 가장 급한 사용자·Role 5개까지만 들어갑니다. 계정 번호는 뒤 4자리만 적고 액세스 키 ID는 적지 않습니다.

Role 이름과 어디가 위험한지는 적혀 있습니다. 볼 수 있는 사람이 정해진 곳에만 붙이세요.

## GitHub Actions에서 돌리기

**비공개 저장소에서만 쓰세요.** 공개 저장소에서는 로그와 요약을 누구나 볼 수 있습니다. `out/` 폴더의 결과 파일은 공개 저장소에 올리면 안 됩니다. 계정의 공격 경로가 그대로 들어 있습니다.

이 예시는 GitHub와 AWS의 문서를 보고 썼고, 실제 AWS 계정에서는 아직 돌려 보지 못했습니다.

### 1. AWS에 Role 만들기

저장된 액세스 키 대신 OIDC로 로그인합니다. 계정에 `https://token.actions.githubusercontent.com` 제공자가 없으면 먼저 만듭니다(대상은 `sts.amazonaws.com`). [GitHub 문서](https://docs.github.com/en/actions/how-tos/secure-your-work/security-harden-deployments/oidc-in-aws)에 방법이 있습니다.

Role에는 [필요한 권한](how-it-works.ko.md#필요한-권한)만 주고, 신뢰 정책에는 저장소와 브랜치를 끝까지 적습니다.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": {
        "Federated": "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"
      },
      "Action": "sts:AssumeRoleWithWebIdentity",
      "Condition": {
        "StringEquals": {
          "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
          "token.actions.githubusercontent.com:sub": "repo:octo-org/iam-check:ref:refs/heads/main"
        }
      }
    }
  ]
}
```

- `octo-org/iam-check`와 `111122223333`을 내 저장소와 계정으로 바꿉니다.
- **2026-07-15 뒤에 만든 저장소는 `sub`에 번호가 붙습니다.** `repo:octo-org@123456/iam-check@456789:ref:refs/heads/main`처럼 조직과 저장소의 번호까지 적어야 로그인됩니다.
- `repo:octo-org/*`처럼 넓히면 조직의 모든 저장소가 이 Role을 쓸 수 있습니다. `sub`를 빼면 GitHub의 누구나 쓸 수 있습니다.

### 2. 워크플로 넣기

비공개 저장소의 `.github/workflows/iam-check.yml`입니다.

```yaml
name: iam-check
on:
  schedule:
    - cron: '17 22 * * *' # UTC. 한국 시간으로 매일 아침 7시 17분
  workflow_dispatch:
permissions:
  id-token: write # OIDC로 로그인하는 데 필요
  contents: read
jobs:
  check:
    runs-on: ubuntu-latest
    timeout-minutes: 30
    steps:
      # 도구를 받는다. COMMIT_SHA에는 직접 확인한 커밋의 전체 해시를 적는다
      - uses: actions/checkout@v7
        with:
          repository: HaeDalWang/iam-lanternfish
          ref: COMMIT_SHA
      - uses: actions/setup-node@v7
        with:
          node-version: 22
      - run: npm ci --ignore-scripts

      # 계정마다 이 단계를 하나씩 둔다. aws-profile 이름을 --profiles에 쉼표로 적는다
      - uses: aws-actions/configure-aws-credentials@v6
        with:
          role-to-assume: arn:aws:iam::111122223333:role/iam-check
          aws-region: ap-northeast-2
          aws-profile: prod

      # new-high가 비교할 지난 결과. findings.json만 남긴다
      - uses: actions/cache/restore@v6
        with:
          path: out/*/findings.json
          key: iam-check-${{ github.run_id }}-${{ github.run_attempt }}
          restore-keys: iam-check-

      - run: node iam-lanternfish.mjs --profiles prod --regions ap-northeast-2,us-east-1 --fail-on new-high

      # 위험을 찾아 실패로 끝나도 요약과 결과를 남긴다
      - if: always()
        run: |
          latest=$(ls -d out/*/ | tail -1)
          if [ -f "${latest}summary.md" ]; then cat "${latest}summary.md" >> "$GITHUB_STEP_SUMMARY"; fi
      - if: always()
        uses: actions/cache/save@v6
        with:
          path: out/*/findings.json
          key: iam-check-${{ github.run_id }}-${{ github.run_attempt }}
```

- 작업이 실패로 끝나면 GitHub가 알려 줍니다. 위험을 찾은 것(2)인지 읽지 못한 것(3)인지는 로그의 마지막 줄에 있습니다.
- 캐시에는 전체 계정 번호와 액세스 키 ID가 든 `findings.json`이 들어갑니다. 이 저장소의 다른 워크플로도 읽을 수 있으니 점검만 하는 저장소를 따로 두는 것이 안전합니다.
- 캐시는 일주일 동안 쓰지 않으면 지워집니다. 지워지면 다음 점검은 모두 새 위험으로 보고 2로 끝납니다.
- 액션도 태그 대신 커밋 해시로 적으면 더 안전합니다.
