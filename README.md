# iam-lanternfish

**Who can reach admin access in your AWS accounts?**

A command-line tool that reads IAM in your AWS accounts and shows who can become admin, and how, in a single HTML file.

- **It calculates what is really allowed** instead of matching policy text. It accounts for Deny, conditions, and permission boundaries, and for organization policies (SCPs and RCPs) if you ask it to.
- **Follows the path to the end.** It chains several steps, such as moving to a Role, changing permissions, or changing Lambda code, and it crosses accounts. Crossing accounts has only been tested with made-up data so far.
- **No server and no database.** It sends only read commands to AWS, and the result stays on your computer.

[한국어](README.ko.md) · [Live demo](https://haedalwang.github.io/iam-lanternfish/demo/#lang=en) · [Guide](docs/guide.md) · [How it works](docs/how-it-works.md)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/path-en-dark.svg">
  <img src="docs/img/path-en.svg" alt="Path: external account 777788889999 enters the partner-support Role with no conditions, changes the code of the Lambda function migrate-orders-2025, and gets the admin Role data-migration-lambda">
</picture>

One of the paths this tool found in 2 accounts of a made-up company. A Lambda function runs with the permissions of its Role, so whoever can change its code gets those permissions. See them all in the [live demo](https://haedalwang.github.io/iam-lanternfish/demo/#lang=en).

## Quick start

Requires Node.js 22 or later. To read your own accounts you also need AWS CLI v2 and a signed-in profile for each account ([permissions it needs](docs/how-it-works.md#permissions)).

```sh
git clone https://github.com/HaeDalWang/iam-lanternfish
cd iam-lanternfish
npm ci --ignore-scripts

# Start with the example of a made-up company, without an AWS account
node iam-lanternfish.mjs --demo

# Your account. For several accounts, separate profiles with commas: --profiles prod,staging,security
# --regions lists the Regions where you use EC2, Lambda, ECS, and EKS
node iam-lanternfish.mjs --profiles my-profile --regions ap-northeast-2,us-east-1
```

It ends by printing the command that opens the result. To include organization policies, add `--org-profile` with a profile of your organization's management or delegated administrator account. The other options are in `--help`. To check every day, see [Run it on a schedule](docs/scheduled-runs.md).

## Why I built this

I have responded to a security incident. It taught me how delicate that work is. What matters most is a view you can decide from: being able to check what is true. This tool aims for judgments that are clear, correct, and fast.

## What it tells you

- Who can become admin, what to fix first, and how many of those paths the fix cuts
- Who can enter from outside, through other accounts or an outside login (OIDC) such as GitHub Actions
- Who can download all your data or read secrets, and what an attacker could do with the user or Role you pick
- Commands that stop a risky Role, and commands that undo it. It only shows them and never runs them
- What is new and what is resolved since the previous check, and old access keys

## How far you can trust it

- **Published escalation paths:** It finds all 93 AWS paths at [pathfinding.cloud](https://github.com/DataDog/pathfinding.cloud) in a made-up account. 37 of them depend on settings it does not read, so they are shown as "only when conditions match" (`npm run coverage`, [how this is counted](docs/how-it-works.md#published-paths)).
- **Permission calculation:** Compared with the AWS Policy Simulator in one real account, all 372 cases matched (2026-12-31, `npm run compare`). Permissions with conditions are left out of the comparison.
- **What it could not read is never hidden.** It is listed as failed to read, and a Role whose policy could not be read is raised to the highest severity.

**No path found does not mean safe.** Bucket and KMS key policies are not included yet. Two or more different accounts, Lambda and ECS read through AWS Config, EKS clusters, and SCPs and RCPs have not been checked in a real account. The full list is in [What it does not do yet](docs/guide.md#what-it-does-not-do-yet).

**The `out/` folder holds the attack paths of your accounts as they are.** Do not commit it or upload it to a public link ([Security](docs/guide.md#security)).

## When another tool fits better

This tool fits when you want to see the paths to admin, and what to fix first, without a server or a graph database. In these cases another tool fits better.

| Tool | Best when you want to | Last commit on the default branch |
| --- | --- | --- |
| [AWSHound](https://github.com/AWSHound/AWSHound) | See AWS attack paths in BloodHound. It accounts for Deny, permission boundaries, and SCPs | 2026-08-18 |
| [cloud-audit](https://github.com/gebalamariusz/cloud-audit) | Check the settings of 25 AWS services, not only IAM, and get commands and Terraform to fix them | 2026-09-08 |
| [pathbreak-audit](https://github.com/pathbreak-io/pathbreak-audit) | Scan one account for risky permissions from the command line and get suggestions for what to remove | 2026-12-29 |
| [PMapper](https://github.com/nccgroup/PMapper) | Generate a privilege escalation graph as an SVG | 2022-02-03 |
| [awspx](https://github.com/ReversecLabs/awspx) | Explore permission relationships in a web UI (requires Docker) | 2021-08-25 |
| [Cartography](https://github.com/cartography-cncf/cartography) | Collect non-IAM assets alongside IAM into Neo4j | 2026-12-31 |
| [iam-lens](https://github.com/act-security-labs/iam-lens) | Check individual requests from the command line (iam-lanternfish uses it to calculate permissions) | 2026-12-26 |
| [IAM Access Analyzer](https://docs.aws.amazon.com/IAM/latest/UserGuide/what-is-access-analyzer.html) | Use an official AWS tool to check who can access a specific resource | Run by AWS |

Written on 2027-01-01 from each tool's documentation and repository. We did not install and compare them.

## Contributing and license

You can add a rule and test it without an AWS account. See [CONTRIBUTING.md](CONTRIBUTING.md). If the tool missed something risky, please [report it privately](SECURITY.md).

AGPL-3.0-or-later, because `iam-lens` and `iam-collect`, which it uses to calculate permissions, are AGPL. The npm package holds only the files of these libraries that it runs. Their versions, where their source is, and what was changed are in `lib/SOURCES.md` inside the package.
