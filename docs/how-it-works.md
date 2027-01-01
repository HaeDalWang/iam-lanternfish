# How it works

This tool reads IAM data, compute connections, and CloudTrail records across multiple AWS accounts. It calculates effective permissions and paths to admin. Results are grouped by risk level and saved as an HTML file (`map.html`), JSON files (`findings.json`, `map.json`), and a short summary (`summary.md`).

```mermaid
flowchart LR
  A[Read] --> B[Calculate permissions] --> C[Find connections] --> D[Search paths] --> E[Rate risk] --> F[Compare]
```

## Example walkthrough

Here is how the `partner-support` role ends up rated `Check immediately` in a 2-account example for the fictional company `acme`. All example data is fabricated, and the actual tool performs the calculation.

1. An external partner account (`777788889999`) can assume the `partner-support` role without conditions.
2. The `partner-support` role can change and run the code of Lambda functions.
3. The Lambda function `migrate-orders-2025` runs with an admin role, so changing its code gives admin access. (Step 1)
4. Because there is a path to admin and an external account can assume it without conditions, it is rated `Check immediately`.

## 1. Read

For each account, the tool sends only read-only AWS CLI commands to collect the information below. Items that cannot be read are not hidden; they are listed as failed to read.

- **Profiles**: If several profiles point to the same account, only the first one listed is used, and the output says which were skipped. The next one is used only when the first cannot read IAM.
- **IAM**: Reads account-wide IAM details (`get-account-authorization-details`) and the current versions of attached AWS managed policies. Managed policy versions do not change, so they are stored in the user cache folder (`iam-lanternfish` under `~/.cache` on Linux, `~/Library/Caches` on macOS, `%LOCALAPPDATA%` on Windows) and reused.
- **Compute**: Reads roles for EC2 instances and for Lambda and ECS recorded in AWS Config. Responses from `lambda:ListFunctions` and `ecs:DescribeTaskDefinition` include environment variable values with no option to exclude them. To keep secrets out of the tool, it reads these from AWS Config instead (only regions with Config enabled appear). If Config does not record Lambda or ECS, that is listed as failed to read instead of showing zero.
- **EKS**: For IRSA, the namespace and service account written in the trust policy are treated as the compute. For Pod Identity, associations are read per cluster, only if some role trusts `pods.eks.amazonaws.com`. The list API (`ListPodIdentityAssociations`) does not return the role, so `DescribePodIdentityAssociation` is called once per association.
- **CloudTrail**: Reads records of roles actually assumed over the last 7 days. It separates humans/other accounts from AWS services, keeps only counts, and does not store raw records.

## 2. Calculate permissions

The tool calculates actually allowed actions rather than relying on strings written in policies. For each user and role, it uses open-source `iam-lens` to combine attached policies, group policies, wildcards, `Deny`, and permissions boundaries.

**No target restriction** does not only mean `Resource: *`. An ARN that covers every resource of that type in the account or in one region (for example `arn:aws:iam::111122223333:role/*`) counts the same. So does a `NotResource` that does not exclude the whole type.

A condition applies only to the targets of the statement it is written in. For example, the AWS managed policy `AmazonECS_FullAccess` can pass any Role to ECS tasks, but only Roles whose names start with `ecsInstanceRole` to EC2. `iam-lens` merges two such statements into one, so `permissions.mjs` replaces its three steps that merge, intersect, and subtract statements. If a `Deny` has a condition, or the targets of a policy and a permissions boundary only partly overlap, the permission counts as "only when conditions match". `npm test` compares this calculation with a direct evaluation of every statement on 500 random policies.

Permissions written for resources that cannot use that action are excluded (for example, `s3:ListAllMyBuckets` scoped to a single bucket). Resource policies such as bucket or KMS key policies are not included.

### Organization policies (SCPs and RCPs)

Organization policies can only be read from the organization's management account or a delegated administrator account. Pass a profile of that account with `--org-profile`, and the tool reads every OU between each account and the root, and every policy attached along the way. `iam-lens` computes what they block.

- Findings that disappear because of an organization policy are listed separately as "Blocked by SCP" (`blocked` in `findings.json`). They are not counted as findings.
- When only part of a finding is blocked, the remaining finding says "Organization policies block part of this" and what it would be without them (`partlyBlocked`).
- Only a `Deny` that always applies counts as blocking. When its condition depends on the request, such as the region, the finding stays and is marked "May be blocked, depending on conditions in an organization policy" (`mayBeBlocked`). `aws:PrincipalArn`, `aws:PrincipalAccount`, `aws:PrincipalOrgID`, and `aws:PrincipalIsAWSService` have one fixed answer per user or Role, so they are evaluated. If the value holds a policy variable (`${...}`), it is not evaluated and the finding is only marked as possibly blocked.
- They are not applied to the management account or to service-linked roles ([AWS documentation](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_scps.html)).
- Whether an RCP blocks an outside account or IdP named in a trust policy is not computed. If the account's RCPs have a `Deny` on actions such as `sts:AssumeRole`, the finding stays and is marked as possibly blocked.
- If any policy that applies to an account cannot be read, none are applied to that account. If the policies were read but the calculation fails, none are applied to any account. In that case, and without `--org-profile`, "SCPs not checked" appears at the top of the screen.
- Each check computes once without organization policies, once with only what they always block, and, if there are conditional policies, once more with all of them. This sends no extra calls to AWS.
- An RCP applies to resources in the account it covers. Because the tool does not read resource policies, ways to read a bucket in an account that was not checked are never shown, with or without RCPs.

## 3. Find connections

The tool finds connections where permissions carry over, including roles attached to EC2, Lambda, ECS, and EKS, as well as cross-account paths.

- **assume**: Connects only when both the trust policy and the caller's permissions allow it.
- **PassRole**: Connects only when the caller can `iam:PassRole` that role, the role's trust policy allows that service, and the action to run the service (for example, `cloudformation:CreateStack` for CloudFormation) is also allowed. It also checks the `iam:PassedToService` condition. `routes.mjs` lists the actions for each of the 19 services. If the path also needs something that must already exist and is not read (a Batch job queue, an ECS task definition, a second role; an ECS cluster is assumed to exist), or one of the actions is allowed only with a condition, it is "only when conditions match".
- **IAM changes**: A principal that can change another role's trust policy (`iam:UpdateAssumeRolePolicy`) or create another user's access key or password (`iam:CreateAccessKey`, `iam:CreateLoginProfile`, `iam:UpdateLoginProfile`) can become that principal. The tool does not read whether a password already exists, so password changes are marked "only when conditions match".
- **Running compute**: Entering EC2 through SSM (`ssm:SendCommand`, `ssm:StartSession`) or EC2 Instance Connect (`ec2-instance-connect:SendSSHPublicKey`), changing its user data, which runs the next time it starts (`ec2:ModifyInstanceAttribute`), deploying to it with CodeDeploy (`codedeploy:CreateDeployment` and `RegisterApplicationRevision`), changing Lambda code (`lambda:UpdateFunctionCode`), or running a command in an ECS container (`ecs:ExecuteCommand`) gives the role of that compute. Only compute that was actually read is connected. Whether the SSM agent or ECS Exec is on, whether the SSH port is open, whether the server will be stopped and started, and which servers CodeDeploy deploys to are not read, so these are "only when conditions match". For Lambda, the path is unconditional only if the caller can also run the changed function (`lambda:InvokeFunction`) or let another account run it (`lambda:AddPermission`).
- **Resources that are not read**: Changing or running an existing CloudFormation stack, CodeBuild project, SageMaker notebook, Step Functions state machine, App Runner service, Glue development endpoint, Batch job, EC2 launch template, or Bedrock AgentCore resource gives its role without PassRole. The tool does not read which role each one uses, so every role in the account that trusts that service is connected as "only when conditions match".
- **Making itself admin**: A principal that can change the policies of itself, or of a user or role it can move to through the connections above, can become admin. So can one that can create a new user or role and attach a policy to it.
- **Paths to admin**: Follows the connections above to find the shortest path to a role with admin permissions (BFS). It looks for an unconditional path first. If none exists, it marks a conditional path as "only when conditions match".

### What to fix first

The tool collects the paths to admin and finds, in order, up to 3 places where one fix cuts the most of them (`fixes.mjs`, `fixFirst` in `findings.json`).

- **Path**: counted once per starting point. That is a user or Role that is not admin yet but can become admin through another one, or someone outside entering a Role whose trust policy is open without conditions. So a Role open to the outside can have two paths.
- **Place to fix**: a Role's trust policy, or the permissions of a user or Role. It never suggests reducing a principal that is an admin to begin with. When a trust policy in the same account names a principal directly, that principal can assume the Role without any permission of its own, so only the trust policy counts as a place to fix. Every connection that goes through it is removed and the paths are computed again. If a path can still get there another way, even one that works only when conditions match, it does not count as cut.
- **Order**: places that cut the most paths from outside come first, then those that cut the most paths. From the second one on, the count uses the paths left after the fixes above it.
- The actions listed when permissions should be reduced are examples, one per connection. Other actions may lead to the same place, so check again after fixing.

### Published paths

`npm run coverage` counts how many of the 93 AWS paths at [pathfinding.cloud](https://github.com/DataDog/pathfinding.cloud) the tool finds. It makes one user or role per path with only the permissions that path needs, one admin role per service, and runs the real tool on that made-up account. It uses no network. `npm test` fails if the score drops.

| Result | Paths | Meaning |
| --- | --- | --- |
| Without conditions | 56 | The listed permissions are treated as enough. An ECS cluster and whether the target user already has a password are not checked |
| Only when conditions match | 37 | Something that is not read must also be true, for example that a CodeBuild project uses that admin role |
| Left out | 0 | |
| Missed | 0 | |

- The score covers these 93 paths only. It is not a promise that every way to become admin is found.
- The path IDs, permissions, and services are copied into `tools/pathfinding/paths.json` (Apache-2.0, taken on 2026-12-31).
- Two paths follow the AWS documentation where the source differs. For `batch-001`, the role must trust `ecs-tasks.amazonaws.com` ([AWS Batch](https://docs.aws.amazon.com/service-authorization/latest/reference/list_batch.html)), not `batch.amazonaws.com`. For `gamelift-001`, it must trust `gamelift.amazonaws.com` ([GameLift Servers](https://docs.aws.amazon.com/gameliftservers/latest/developerguide/setting-up-role.html)), not `ec2.amazonaws.com`.
- For `cloudformation-003` and `cloudformation-004`, the tool looks at the StackSet administration role that is passed. Which execution role it can enter is found as an assume connection.

## 4. Rate risk

Admin-level permissions are raised to `Check immediately` if they can be reached externally without conditions or are attached to compute. The criteria are in `analyze.mjs`, and their names and descriptions are in `text.json`.

| Risk level | Criteria |
| --- | --- |
| Check immediately | Has admin-level permissions (admin, admin when conditions match, nearly all permissions, unrestricted IAM policy changes, can make itself admin, unrestricted PassRole) or a path to admin, and is attached to compute or assumable externally without conditions<br>Trust policy `Principal` is `*` with no conditions (`Review recommended` if conditions exist)<br>Trust policy for GitHub Actions or another shared external IdP (GitLab, Terraform Cloud, and others) does not restrict the organization<br>Any pod in an EKS cluster can assume it and it has admin-level permissions<br>Reads all data without conditions, and is attached to compute or assumable externally without conditions<br>Policy contents cannot be read |
| Review recommended | Has the admin-level permissions or path above, without compute or external connections<br>Reads secrets or SSM parameters without target restrictions<br>Reads all data, without compute or external connections<br>Reads secrets written in settings, and is attached to compute or assumable externally without conditions<br>Assumable by an external account without conditions<br>Assumable by any pod in an EKS cluster |
| Review later | Reads secrets written in settings, without compute or external connections<br>Assumable by an external account with conditions (`Review recommended` if it has admin-level permissions)<br>Assumable by 5 or more principals (`Review recommended` if it has admin-level permissions)<br>Unused for more than 90 days (from IAM `RoleLastUsed`) |
| No findings | Does not match the criteria above (does not mean it is safe) |

### Permissions that read data

The tool looks at which actions are allowed without a target restriction, not at policy names such as `ReadOnlyAccess`. Actions that need a condition are shown as "only when conditions match".

| Finding | Actions |
| --- | --- |
| Downloads all data | `s3:GetObject`, `s3:GetObjectVersion`, `dynamodb:Scan`, `Query`, `GetItem`, `BatchGetItem`, `PartiQLSelect`, `sqs:ReceiveMessage`, `logs:GetLogEvents`, `FilterLogEvents`, or both `logs:StartQuery` and `GetQueryResults` |
| Reads secrets written in settings | `lambda:ListFunctions`, `GetFunction`, `GetFunctionConfiguration`, `ListVersionsByFunction`, `ecs:DescribeTaskDefinition`, `ec2:DescribeInstanceAttribute`, `DescribeLaunchTemplateVersions`, `GetLaunchTemplateData`, `codebuild:BatchGetProjects` |

- `ViewOnlyAccess` and `SecurityAudit` match "Reads secrets written in settings" too, because a password written in an environment variable or in user data is visible to them.
- A Role that only has `s3:GetObject` blocked can still download by version ID with `s3:GetObjectVersion` ([GetObject API documentation](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObject.html)). It is shown as "only GetObject is blocked; downloads by version ID still work".
- If only bucket ARNs (`arn:aws:s3:::*`) are blocked, an S3 access point may still allow reading. Whether one exists is not read, so this is shown as "only when conditions match".
- Ways to read data with actions outside the table are not found.
- Bucket policies and KMS key policies are not read. If they block access, the download may not work in practice.

### If this access is taken over

Shows what can be done with the permissions of the selected user or role, in five groups. This does not change the risk level.

| Group | What it looks at |
| --- | --- |
| Take data out | The actions in the table above, reading secrets and SSM parameters, sharing snapshots outside (`ec2:ModifySnapshotAttribute`, `rds:ModifyDBSnapshotAttribute`) |
| Gain other access | Paths to admin, and users and roles that can be reached |
| Keep a way back in | `iam:CreateAccessKey`, `CreateUser`, `CreateLoginProfile`, `UpdateLoginProfile`, `UpdateAssumeRolePolicy` |
| Hide traces | `cloudtrail:StopLogging`, `DeleteTrail`, `PutEventSelectors`, `guardduty:DeleteDetector`, `config:StopConfigurationRecorder` |
| Delete or run up costs | `s3:DeleteObject`, `DeleteObjectVersion`, `kms:ScheduleKeyDeletion`, `ec2:RunInstances`, `bedrock:InvokeModel` |

- A narrow target such as one bucket still counts as `possible`, marked "some targets only". `With conditions` means the policy has a condition, or it depends on a setting that was not read.
- `kms:ScheduleKeyDeletion` also needs the KMS key policy, which is not read, so it is `with conditions`.
- If policies, compute, or another account could not be read and the answer depends on them, it is `unknown`, not `not possible`.
- `Not possible` means none of the actions in the table are allowed. It does not rule out other ways.

### Access keys

| What | API | Risk level |
| --- | --- | --- |
| An active key created more than 90 days ago | `iam:ListAccessKeys`, `iam:GetAccessKeyLastUsed` | `Review recommended` |
| A root user access key or signing certificate | `iam:GetAccountSummary` | `Check immediately` |

- 90 days comes from [IAM.3](https://docs.aws.amazon.com/securityhub/latest/userguide/iam-controls.html) in AWS Security Hub.
- Inactive keys are listed but not counted as a risk. For root, an inactive key is enough, because AWS only tells whether one exists.
- `No recorded use` means not used since April 22, 2015.
- Why not the credential report: it can be up to 4 hours old, and it has no key IDs, which the commands to turn off a key need.
- Without permission, only that part shows as `failed to read`.

### OIDC trust policies

The conditions each provider needs follow the [AWS table](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_providers_oidc_secure-by-default.html). AWS checks them only when a trust policy is created or changed, so older roles may lack them. A condition whose value does not name an organization is reported too.

| Provider | Reported | Not reported |
| --- | --- | --- |
| EKS IRSA | no `sub`, `system:serviceaccount:*` | `system:serviceaccount:payments:*` |
| GitHub Actions | no `sub`, `repo:*`, `repo:acme*` | `repo:acme/*`, `job_workflow_ref` starting with `acme/` |
| GitLab, Terraform Cloud, and others | no `sub` (`aud` for some), `organization:*` | `organization:acme:*` |

## 5. Compare with the previous run

Each risk item gets a unique ID (criterion + user/role + evidence) to compare with the previous run and show new and resolved risks. Accounts that could not be read this time are excluded from the comparison. Unread items must not appear as "resolved". IDs hold no translated text, so runs in different languages compare cleanly. Results from when only Korean existed are converted before comparing.

## 6. Commands to respond

For each user or role with a risk, the tool writes commands to paste into bash or zsh. It does not run them. `findings.json` holds the same commands under `commands`, by ARN, with `reversible` telling whether they can be undone.

- **Stop**: Attaches the AWS managed policy `AWSDenyAll`, which blocks every action. The command to undo it is right below.
- **Turn off an access key**: For each active key, a command to make it `Inactive` and one to turn it back on. Folded, because they hold the full key ID.
- **Delete**: Saves the current settings to a file → detaches policies → removes it from instance profiles and groups → deletes it. It goes on only after checking that the saved file contains the role. If the last delete fails, it attaches `AWSDenyAll` to keep it stopped.
- Every command first checks the account number of the profile, and nothing runs after a step that fails.
- If it is attached to compute or was used in the last 7 days, it is marked "In use now". If there is no such sign but some compute or CloudTrail events could not be read, it says the check is incomplete. Console sign-ins are not read, so for users it always says so unless a key was used in the last 7 days. If it is the role behind the profile that ran the check, the tool warns that you cannot undo it with that profile.
- No commands are made for service-linked roles or for roles created by IAM Identity Center (`/aws-reserved/`), or for the root user.
- No commands are made if a name does not follow IAM rules (letters, digits, and `_+=,.@-`).
- Deleting a user also deletes its access keys. MFA devices, SSH keys, certificates, and service-specific credentials (Git, Bedrock API keys) are not read, so the last command fails if any remain.

![Commands to respond for the web-server role](img/commands-en.png)

## Safeguards against errors

- **Unreadable policies are raised to `Check immediately`**: They are not treated as having no permissions. This was added after a role deleted mid-read once came back as "no risk".
- **Conditional admin is shown too**: `Action: *` with an MFA or region condition is reported as "admin when conditions match". It is not hidden under "no findings".
- **Empty conditions (`"Condition": {}`) are treated the same as no conditions**: This was fixed after an empty condition was once misclassified as "conditional". Unreadable policies and empty conditions both have automated tests.
- **The tool stops without output if it cannot read back every stored account**: A missing account hides cross-account paths. This happened on Linux when the output path contained uppercase letters, and is fixed.
- **Verified with AWS Policy Simulator**: In a comparison of 2,052 cases in a single real account, 0 cases were reported as not allowed when actually allowed. The 11 cases reported as allowed when actually not allowed were fixed by filtering out invalid resource-action combinations. In a later sample of 479 cases, 1 was reported as allowed when it was not. Conditional permissions are excluded from this comparison and shown as "only when conditions match". These numbers measure permission calculation, not risk ratings. They predate `npm run compare` (`tools/compare.mjs`), which lets anyone repeat this kind of comparison.
- **Calculation starts only after every user is stored**: The storage library reported it was done while users were still being written. An admin who gets the permission through a group could then look harmless. This is fixed and has a test.

## Permissions

Only the IAM read permissions are required. If the remaining permissions are missing, only those sections are listed as failed to read. `sts:GetCallerIdentity` requires no extra permissions.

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

The profile passed with `--org-profile` also needs the permissions below. Other profiles do not.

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

## Code layout

| Path | Role |
| --- | --- |
| `iam-lanternfish.mjs` | Reading, and writing files (`map.html`, `findings.json`, `map.json`, `summary.md`), and the exit code |
| `analyze.mjs` | Finding connections and paths, and rating risks |
| `permissions.mjs` | Works out what one user or Role can do, where, and under which conditions |
| `organization.mjs` | Reads organization policies (SCPs and RCPs) and stores them so `iam-lens` can read them |
| `commands.mjs` | Writes the commands to respond, as text |
| `exposure.mjs` | Judges what leaks if a principal is taken over |
| `fixes.mjs` | Computes how many paths one fix cuts |
| `store.mjs` | Stores the IAM data for `iam-lens` to read |
| `summary.mjs` | Writes the short summary (`summary.md`), with account numbers and key IDs masked |
| `routes.mjs` | Which actions give the role of an AWS service |
| `trust.mjs` | Judges OIDC trust policies |
| `text.json`, `text.mjs` | Every message on the screen, in the terminal, and in the output files (Korean and English). A test fails if one side is missing. |
| `view.html` | Screen template; data is inserted here to make `map.html` |
| `demo/` | Fictional company data and mock `aws` CLI. `demo/picture.mjs` draws the first picture of the README from the demo result |
| `demo/install-check.mjs` | Installs the packed tool into an empty folder and runs it to the end (`npm run test:install`) |
| `tools/compare.mjs` | Compares permission results with the AWS Policy Simulator (`npm run compare`). Not part of the installed tool. |
| `tools/pack.mjs` | Builds the npm package (`npm run pack`). Copies only the library files that run into `lib/`, which leaves out the AWS SDK. |
| `tools/coverage.mjs`, `tools/pathfinding/` | Counts how many published paths are found (`npm run coverage`), and the path list with its license |
| `test/` | Runs the actual tool with the fictional company data to check results |
