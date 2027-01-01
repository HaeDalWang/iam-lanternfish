# Run it on a schedule

With `--fail-on`, the exit code alone tells you whether the check passed.

[한국어](scheduled-runs.ko.md) · [README](../README.md)

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Pass. No matching findings, and everything could be read |
| 1 | The check could not run: not logged in, or a wrong option |
| 2 | There is a matching finding |
| 3 | No matching findings, but something could not be read. This is not a pass |

Codes 2 and 3 appear only with `--fail-on`. If there are both findings and unread parts, the code is 2.

| Value | Ends with 2 when |
| --- | --- |
| `high`, `medium`, `low` | there is any finding at that severity or above |
| `new-high`, `new-medium`, `new-low` | a finding at that severity or above was not in the previous check |

- The previous check is the latest result in the `--out` folder. If there is none, every finding counts as new.
- These count as new too: a finding whose severity went up, the findings of an account that was not read last time, and findings that appear because an organization policy was loosened.
- **`new-` tells you only once.** The next check passes even if you did not fix it. To keep failing on what is left, use `high`.

An account where something can never be read keeps ending with 3. A Region without AWS Config is a common reason. Look at `Failed to read` in `summary.md`, then grant the permission or take that Region out of `--regions`. **Without a Region, the Roles attached to its EC2, Lambda, ECS, and EKS and its CloudTrail records are not looked at at all.** Take out only Regions you have nothing in.

## The summary file

`out/<run time>/summary.md` holds only what is new, what is resolved, what could not be read, and up to 5 most urgent users and Roles. Account numbers show only the last 4 digits, and access key IDs are left out.

It does name Roles and what is wrong with them. Post it only where you know who can read it.

## Run it in GitHub Actions

**Use a private repository only.** In a public repository anyone can read the logs and the summary. Never upload the result files in `out/` to a public repository: they hold the attack paths of your account.

This example follows the GitHub and AWS documents. It has not been run against a real AWS account yet.

### 1. Make a Role in AWS

Log in with OIDC instead of stored access keys. If the account does not have the provider `https://token.actions.githubusercontent.com` yet, create it first, with the audience `sts.amazonaws.com`. The [GitHub docs](https://docs.github.com/en/actions/how-tos/secure-your-work/security-harden-deployments/oidc-in-aws) show how.

Give the Role only the [required permissions](how-it-works.md#permissions), and name the repository and branch in full in the trust policy.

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

- Replace `octo-org/iam-check` and `111122223333` with your repository and account.
- **A repository created after 2026-07-15 has numbers in `sub`.** Write the IDs of the organization and repository too, like `repo:octo-org@123456/iam-check@456789:ref:refs/heads/main`, or the login fails.
- With something wide like `repo:octo-org/*`, every repository of the organization can use this Role. Without `sub`, anyone on GitHub can.

### 2. Add the workflow

Put this in `.github/workflows/iam-check.yml` of a private repository.

```yaml
name: iam-check
on:
  schedule:
    - cron: '17 22 * * *' # UTC. Every day at 22:17
  workflow_dispatch:
permissions:
  id-token: write # Needed to log in with OIDC
  contents: read
jobs:
  check:
    runs-on: ubuntu-latest
    timeout-minutes: 30
    steps:
      # Get the tool. COMMIT_SHA is the full hash of a commit you have checked
      - uses: actions/checkout@v7
        with:
          repository: HaeDalWang/iam-lanternfish
          ref: COMMIT_SHA
      - uses: actions/setup-node@v7
        with:
          node-version: 22
      - run: npm ci --ignore-scripts

      # One of these steps per account. List the aws-profile names in --profiles, separated by commas
      - uses: aws-actions/configure-aws-credentials@v6
        with:
          role-to-assume: arn:aws:iam::111122223333:role/iam-check
          aws-region: ap-northeast-2
          aws-profile: prod

      # The previous result for new-high to compare with. Keep only findings.json
      - uses: actions/cache/restore@v6
        with:
          path: out/*/findings.json
          key: iam-check-${{ github.run_id }}-${{ github.run_attempt }}
          restore-keys: iam-check-

      - run: node iam-lanternfish.mjs --profiles prod --regions ap-northeast-2,us-east-1 --fail-on new-high

      # Keep the summary and the result even when a finding ends the job as failed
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

- GitHub notifies you when the job fails. The last line of the log says whether something was found (2) or could not be read (3).
- The cache holds `findings.json`, with full account numbers and access key IDs. Other workflows of the same repository can read it, so a repository used only for this check is safer.
- A cache that is not used for a week is deleted. The next check then counts every finding as new and ends with 2.
- It is safer to name actions by commit hash instead of by tag as well.
