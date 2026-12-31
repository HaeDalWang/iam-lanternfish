# Security

## Reporting a problem

Please use [private vulnerability reporting](https://github.com/HaeDalWang/iam-lanternfish/security/advisories/new) instead of a public issue. Do not attach real output: `out/` describes attack paths into your accounts.

A result that says something is **not** possible when it is counts as a security problem. Please report it, with the policy reduced to a small example.

## What the tool does with your account

- It calls the AWS CLI with the commands listed in [Permissions](docs/how-it-works.md#permissions). All of them only read. The optional `npm run compare` also calls `iam:SimulatePrincipalPolicy`, which only reads.
- It shows commands that stop or delete a user or Role. They are text for you to copy; the tool never runs them. A command is not made if a name does not follow IAM naming rules.
- It never calls `lambda:ListFunctions` or `ecs:DescribeTaskDefinition`, because their responses contain environment variable values.
- Results stay on your machine in `out/`. The HTML file makes no network requests and blocks them with a Content Security Policy.
