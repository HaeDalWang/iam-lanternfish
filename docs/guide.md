# Guide

What you see on the screen, how far you can trust it, and what it does not do yet.

[한국어](guide.ko.md) · [README](../README.md) · [How it works](how-it-works.md)

## The screen

The output has 3 views. All three share the same selection.

- **Map** (default): Connects who uses a Role, which Role it is, and why it is risky with lines.
- **Key questions**: Directly answers 8 questions, such as "Who can use admin privileges?" and "Who can enter from outside the account?" "What should I fix first?" counts how many paths to admin one fix cuts.
- **Table**: Shows one row per Role with the risks it triggers.

### What it finds

- Instead of checking raw policy text, it evaluates effectively allowed actions by accounting for wildcards, Deny, and permission boundaries. With `--org-profile` it also includes SCPs and RCPs, and lists the findings they block separately as "Blocked by SCP". It uses open-source `iam-lens` for evaluation.
- Chains assume, IAM changes, PassRole, and changes to existing resources to show step-by-step paths to admin. In a made-up account it finds all 93 AWS paths published at [pathfinding.cloud](https://github.com/DataDog/pathfinding.cloud); 37 of them are shown as "only when conditions match" ([how this is counted](how-it-works.md#published-paths)). Narrow permissions count too, if they let a principal change itself or a Role it can move to. It also connects cross-account paths and Roles attached to EC2, Lambda, ECS, and EKS.
- Finds OIDC trust policies for GitHub Actions, GitLab, Terraform Cloud, EKS, and others that are open to other organizations or to every pod. The conditions each provider needs follow the [AWS table](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_providers_oidc_secure-by-default.html).
- Finds who can download every S3 file, DynamoDB table, SQS message, or log, and who can see secrets written in environment variables. It goes by allowed actions, so `ReadOnlyAccess`, `ViewOnlyAccess`, and a Role with only `s3:GetObject` blocked each get a different answer.
- Shows the age and last use of each user's active access keys, flags keys older than 90 days, and flags a root user key as check immediately.
- Gives AWS CLI commands for each risky user or Role: first one that stops it and can be undone, then, folded away, one that backs it up and deletes it. The tool never runs them.
- Shows what an attacker could do with the selected user or Role: take data out, gain other access, keep a way back in, hide traces, and delete or run up costs. Each is possible, with conditions, not possible, or unknown when something could not be read.
- Counts how many times each Role was actually assumed in CloudTrail over the last 7 days, split between humans/other accounts and AWS services. It also compares against the previous check to show new and resolved risks.
- Unreadable data is never hidden; it is listed as failed to read. If policy content cannot be read, the Role is raised at the highest severity.

## Output files

| File | Purpose |
| --- | --- |
| `map.html` | Output for humans to read. Makes no external requests. |
| `findings.json` | Output for AI agents or scripts to read. Severity is `high`, `medium`, or `low`, and messages come in Korean (`ko`) and English (`en`). |
| `summary.md` | A short summary. Account numbers show only the last 4 digits. |
| `map.json` | Full data. |

The tool prints the result paths and the command to open them when it finishes. If one profile fails, the others are still read, and the end of the output says which profile failed and why. It uses your computer's language: Korean if that is Korean, otherwise English. `--lang en` or the menu at the top of the screen changes it.

## How accurate is it

`npm run compare` picks some of the permissions it read and compares them with the answers of the AWS Policy Simulator. On 2026-12-31, 372 cases were compared in one real AWS account with `--seed` 1, 2, and 3, and **0** were different. Permissions with conditions, KMS, and assuming a Role are left out of the comparison.

Before this script existed, 2,052 cases were compared against the AWS Policy Simulator in one real AWS account. There were **0** cases where it said "not allowed" when the action was actually allowed. All 11 cases where it said "allowed" when it was not were actions that cannot be used on that resource, and the tool was fixed to filter them out.

After the fix, a separate sample of 479 cases had 0 false "not allowed" results and 1 false "allowed" result. Conditional permissions are not judged as allowed or denied; they are labeled as conditional.

These numbers only measure whether each single action is allowed. They do not measure risk ratings such as "can become admin". Apart from OIDC trust policies, those are checked only by tests on made-up data.

You can run the same comparison on your own account. It prints only counts and masked ARNs. See [CONTRIBUTING.md](../CONTRIBUTING.md#compare-with-the-aws-policy-simulator).

## What it does not do yet

- SCPs and RCPs are included only when you pass `--org-profile` with a profile of your organization's management or delegated administrator account. Without it, permissions they block may still appear as allowed. This has been tested only with made-up data, not in a real organization.
- Does not account for resource policies such as those on buckets or KMS keys. Access allowed only through resource policies is omitted.
- Privilege escalation detection follows the 93 paths at pathfinding.cloud as of 2026-12-31. Paths published later, or never published, are missed.
- Resources such as CloudFormation stacks, CodeBuild projects, and SageMaker notebooks are not read. Whoever can change or run them is shown as gaining every Role that trusts that service, "only when conditions match", so harmless ones are shown too.
- Does not find paths that become admin by detaching a policy that contains a Deny.
- A download that a bucket policy or KMS key policy blocks may still appear under "Downloads all data". Other stores such as S3 directory buckets, RDS, and Redshift are not checked.
- Entering a server with an SSH key already on it, or running commands in EKS pods, is not included. Whether the SSM agent or ECS Exec is on, or the SSH port is open for EC2 Instance Connect, is not checked, so those paths are shown as "only when conditions match".
- For the root user, shows only whether an access key or signing certificate exists. Its age is not checked.
- Lambda and ECS connections only appear in regions where AWS Config is on and records those types. Otherwise they are listed as failed to read.
- EKS IRSA is shown from the service account written in the trust policy. Whether that pod is actually running is not checked.
- OIDC providers that are not in the AWS table (self-hosted GitLab, Google, and others) are not judged as open or closed.
- Some parts have not been checked in a real account yet. Lambda and ECS read through AWS Config, EKS clusters, reading 2 or more different accounts at once, and SCPs and RCPs have only been tested with made-up data. OIDC trust policy checks and permission boundaries have been checked in a real account.

## Security

- **Read-only**: Sends only read commands to AWS. The commands it shows for stopping or deleting a Role are text to copy; the tool does not run them. The generated HTML makes no external requests. Required permissions are listed in [Permissions](how-it-works.md#permissions).
- **No secrets collected**: Responses from `lambda:ListFunctions` and `ecs:DescribeTaskDefinition` contain environment variable values with no option to exclude them. To prevent secrets from entering the tool, those APIs are not called and AWS Config is read instead.
- **Handle output carefully**: The `out/` folder contains your accounts' attack paths as-is. It also holds your profile names and full access key IDs, because the commands need them (never the secret keys; AWS does not return those). Elsewhere on the screen only the last 4 characters of a key ID are shown. Do not commit it or upload it to a public link.
