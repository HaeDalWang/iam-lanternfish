# iam-lanternfish

**Who can reach admin access in your AWS accounts?**

A command-line tool that reads IAM across multiple AWS accounts and outputs a single HTML file. It installs no servers, databases, or agents. It sends only read commands to AWS.

[한국어](README.ko.md) · [Quick start](#quick-start) · [Live demo](https://haedalwang.github.io/iam-lanternfish/demo/#lang=en) · [How it works](docs/how-it-works.md)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/map-en-dark.png">
  <img src="docs/img/map-en.png" alt="Map showing a privilege escalation path from an external account to admin">
</picture>

The real tool computed this screen from made-up data: 2 accounts of a fictional company, acme. An external partner account (`777788889999`) can enter through the `partner-support` Role with no conditions. From there it is 1 step to admin: change the code of the Lambda function `migrate-orders-2025`, which runs with an admin Role.

## Quick start

Requires Node.js 22 or later. To read your own accounts you also need AWS CLI v2 and a signed-in profile for each account. The permissions it needs are in [Permissions](docs/how-it-works.md#permissions).

```sh
git clone https://github.com/HaeDalWang/iam-lanternfish
cd iam-lanternfish
npm ci --ignore-scripts

# Start with the example of a made-up company, without an AWS account
node iam-lanternfish.mjs --demo

# Your account
node iam-lanternfish.mjs --profiles my-profile --regions ap-northeast-2,us-east-1

# Several accounts at once: one profile per account, separated by commas. Paths between accounts show up too
node iam-lanternfish.mjs --profiles prod,staging,security --regions ap-northeast-2,us-east-1

# Include what organization policies (SCPs and RCPs) block: pass a profile of the management or delegated account
node iam-lanternfish.mjs --profiles prod,staging,security --org-profile management --regions ap-northeast-2,us-east-1

# Scheduled runs: exit code 2 if there is a high finding that was not in the previous check
node iam-lanternfish.mjs --profiles prod --regions ap-northeast-2 --fail-on new-high

# All options
node iam-lanternfish.mjs --help
```

To check every day, see [Run it on a schedule](docs/scheduled-runs.md) for the exit codes and a GitHub Actions example.

The tool prints the result paths and the command to open them when it finishes. If one profile fails, the others are still read, and the end of the output says which profile failed and why. It uses your computer's language: Korean if that is Korean, otherwise English. `--lang en` or the menu at the top of the screen changes it.

## Why I built this

I have responded to a security incident. It taught me how delicate that work is. What matters most is a view you can decide from: being able to check what is true. This tool aims for judgments that are clear, correct, and fast.

## What it shows

The output has 3 views. All three share the same selection.

- **Map** (default): Connects who uses a Role, which Role it is, and why it is risky with lines.
- **Key questions**: Directly answers 8 questions, such as "Who can use admin privileges?" and "Who can enter from outside the account?" "What should I fix first?" counts how many paths to admin one fix cuts.
- **Table**: Shows one row per Role with the risks it triggers.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/ask-en-dark.png">
  <img src="docs/img/ask-en.png" alt="Key questions view answering who can use admin privileges by showing paths">
</picture>

- Instead of checking raw policy text, it evaluates effectively allowed actions by accounting for wildcards, Deny, and permission boundaries. With `--org-profile` it also includes SCPs and RCPs, and lists the findings they block separately as "Blocked by SCP". It uses open-source `iam-lens` for evaluation.
- Chains assume, IAM changes, PassRole, and changes to existing resources to show step-by-step paths to admin. In a made-up account it finds all 93 AWS paths published at [pathfinding.cloud](https://github.com/DataDog/pathfinding.cloud); 37 of them are shown as "only when conditions match" ([how this is counted](docs/how-it-works.md#published-paths)). Narrow permissions count too, if they let a principal change itself or a Role it can move to. It also connects cross-account paths and Roles attached to EC2, Lambda, ECS, and EKS.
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

## How accurate is it

2,052 cases were compared against the AWS Policy Simulator in one real AWS account. There were **0** cases where it said "not allowed" when the action was actually allowed. All 11 cases where it said "allowed" when it was not were actions that cannot be used on that resource, and the tool was fixed to filter them out.

After the fix, a separate sample of 479 cases had 0 false "not allowed" results and 1 false "allowed" result. Conditional permissions are not judged as allowed or denied; they are labeled as conditional.

These numbers only measure whether each single action is allowed. They do not measure risk ratings such as "can become admin". Those are checked only by tests on made-up data.

You can run the same kind of comparison on your own account with `npm run compare`; it prints only counts and masked ARNs. See [CONTRIBUTING.md](CONTRIBUTING.md#compare-with-the-aws-policy-simulator). The numbers above were measured before this script existed, so they are not its output.

## What it does not do yet

- SCPs and RCPs are included only when you pass `--org-profile` with a profile of your organization's management or delegated account. Without it, permissions they block may still appear as allowed. This has been tested only with made-up data, not in a real organization.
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
- Multiple accounts, Lambda/ECS/EKS connections, OIDC trust policy checks, and permission boundaries have not been tested in real accounts yet. They have only been tested with synthetic data.

## Security

- **Read-only**: Sends only read commands to AWS. The commands it shows for stopping or deleting a Role are text to copy; the tool does not run them. The generated HTML makes no external requests. Required permissions are listed in [Permissions](docs/how-it-works.md#permissions).
- **No secrets collected**: Responses from `lambda:ListFunctions` and `ecs:DescribeTaskDefinition` contain environment variable values with no option to exclude them. To prevent secrets from entering the tool, those APIs are not called and AWS Config is read instead.
- **Handle output carefully**: The `out/` folder contains your accounts' attack paths as-is. It also holds your profile names and full access key IDs, because the commands need them (never the secret keys; AWS does not return those). Elsewhere on the screen only the last 4 characters of a key ID are shown. Do not commit it or upload it to a public link.

## When another tool fits better

| Tool | Best when you want to |
| --- | --- |
| [PMapper](https://github.com/nccgroup/PMapper) | Generate a privilege escalation graph as an SVG |
| [awspx](https://github.com/ReversecLabs/awspx) | Explore permission relationships in a web UI (requires Docker) |
| [Cartography](https://github.com/cartography-cncf/cartography) | Collect non-IAM assets alongside IAM into Neo4j |
| [iam-lens](https://github.com/act-security-labs/iam-lens) | Check individual requests from the command line (used by this tool for evaluation) |
| [IAM Access Analyzer](https://docs.aws.amazon.com/IAM/latest/UserGuide/what-is-access-analyzer.html) | Use an official AWS tool to check who can access a specific resource |

## Contributing

You can add a rule and test it without an AWS account. See [CONTRIBUTING.md](CONTRIBUTING.md). If the tool missed something risky, please [report it privately](SECURITY.md).

## License

AGPL-3.0-or-later. The libraries it uses for evaluation, `iam-lens` and `iam-collect`, are AGPL. The installed package holds only the files of these libraries that it runs. Their versions, where their source is, and what was changed are in `lib/SOURCES.md` inside the package.
