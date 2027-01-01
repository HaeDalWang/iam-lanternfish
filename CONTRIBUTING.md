# Contributing

Thank you for helping. Issues and pull requests are welcome in English or Korean.

## Never share real results

Files in `out/` describe attack paths into your AWS accounts. Do not attach them, paste from them, or show screenshots of them, not even with names removed by hand. Rewrite the case with made-up names. The account numbers in `demo/acme.mjs` (`111122223333` and so on) are safe to use.

- **Something risky was not flagged:** use the [private report](https://github.com/HaeDalWang/iam-lanternfish/security/advisories/new). See [SECURITY.md](SECURITY.md).
- **Something harmless was flagged:** open an issue with the "Not risky, but the tool flagged it" form.

## Set up

You need Node.js 22 or later. You do not need an AWS account.

```sh
git clone https://github.com/HaeDalWang/iam-lanternfish
cd iam-lanternfish
npm ci --ignore-scripts
npm test           # runs the real tool against made-up accounts
npm run coverage   # counts how many published paths to admin are found
npm run demo       # rebuilds docs/demo and the README picture; open docs/demo/index.html in a browser
npm run test:install   # builds the npm package, installs it in an empty folder, and runs it
```

Comments, test names, and demo output are in Korean; `text.json` has every message in both languages. Tests and the demo never reach AWS. `demo/bin/aws` is a stand-in for the AWS CLI that answers from `demo/acme.mjs`:

| Account | Used for |
| --- | --- |
| `acme-prod`, `acme-shared` | The public demo. Changing them changes the screenshots. |
| `acme-lab`, `acme-reach` | Tests only. One small Role or user per case. |
| `acme-paths`, `acme-untrusted`, `acme-other` | Tests and `npm run coverage`. One user or Role per published path in `tools/pathfinding/paths.json`. In `acme-untrusted` no admin Role trusts the service, and in `acme-other` PassRole covers only a Role without permissions, so passing a Role must not lead to admin there. Paths that only change IAM still work in both. |
| `acme-pairs` | Tests only. Policies with a different condition for each target. |
| `acme-team`, `acme-listed`, `acme-manager` | Tests only. An organization with SCPs and RCPs attached to its OUs and accounts. `acme-manager` is the management account, so pass `--org-profile acme-manager`. |
| `acme-large` | 450 generated Roles, to measure how long a check takes. No test reads it. |
| `acme-quiet` | Tests only. An account with nothing to flag, to test the exit codes. |

To look at a test account on the screen (`XDG_CACHE_HOME` keeps the made-up policies out of your real cache):

```sh
XDG_CACHE_HOME=/tmp/lab-cache PATH="$PWD/demo/bin:$PATH" node iam-lanternfish.mjs --profiles acme-lab --regions ap-northeast-2 --out /tmp/lab
```

## Add a new rule

The example adds a rule for principals that can take the account out of AWS Organizations. Replace the names with yours.

**1. Add one case that must be flagged and one that must not** to `roles` in `lab()` in `demo/acme.mjs`. Without the second one, a rule that flags everything would pass.

```js
only('leaves-org', allow('organizations:LeaveOrganization')),
only('reads-org', allow('organizations:DescribeOrganization')),
```

`only(name, ...statements)` makes a Role with an inline policy. `allow(action, resource, condition)` and `deny(...)` make statements; `resource` defaults to `*`. The same file has more helpers for groups, boundaries, and trust policies.

**2. Write the test first**, in `test/leave-org.test.mjs`:

```js
import assert from 'node:assert/strict'
import { mkdtempSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { run } from '../demo/run.mjs'

test('the account can be taken out of the organization', () => {
  const { findings } = run(mkdtempSync(join(tmpdir(), 'iam-lanternfish-test-')), {}, 'acme-lab')
  const rules = (name) => findings.filter((f) => f.principal.endsWith(`/${name}`)).map((f) => f.rule)
  assert.deepEqual(rules('leaves-org'), ['power-leave-org'])
  assert.deepEqual(rules('reads-org'), [])
})
```

Run `node --test test/leave-org.test.mjs`. It should fail because the first list is empty.

**3. Add the rule** in `analyze.mjs`:

- `powersOf` decides what a principal can do. Add a line to its list. `p.anywhere` holds actions allowed without a resource limit or condition. For one target, use `p.allows(action, arn)`.

  ```js
  p.anywhere.has('organizations:LeaveOrganization') && 'leave-org',
  ```

  `p.anywhere` also counts "every bucket" (`arn:aws:s3:::*`) as no limit. It does **not** hold actions that need a condition such as MFA. If your rule leaves those out, add that to "What it does not do yet" in both READMEs. Full admins get only the admin rule, so they never reach your line.
- `ORDER` lists the rules in the order the screen shows them, from most to least important. Add `'power-leave-org'` next to a rule of similar weight. The name is `power-` plus the name you used in `powersOf`.
- `LEVEL` holds the risk level of weaker rules: first the usual level, then the level when the principal is attached to compute or open to outsiders. A rule that is not listed is `medium` and `high`, which fits permissions close to admin. If yours is weaker, add a line. If everything is red, nobody can decide.
- `view.html` shows a new rule by itself in the map and in the details. Its lists `HOT` (more important rules) and the chips in the table are chosen by hand; leave them unless the rule belongs there.

Rules about who can enter a Role are in `trust.mjs` instead, and paths to admin are built from `hops` in `analyze.mjs`. For a new way to get the Role of an AWS service, add its actions to a table in `routes.mjs`.

**4. Add the words** to `text.json`, in Korean and English. If you do not write Korean, put the English text in `ko` as well and say so in the pull request.

```json
"rule.power-leave-org.title": {"ko": "…", "en": "Can leave the organization"},
"rule.power-leave-org.why": {"ko": "…", "en": "Can take this account out of AWS Organizations, so its SCPs stop applying."},
"rule.power-leave-org.tag": {"ko": "…", "en": "Can leave the organization"},
```

`title` names the rule in lists, `why` explains it in the details, and `tag` is the short label on a Role.

**5. Run `npm test`** (about a minute). Your test should pass. `test/demo.test.mjs` may fail if your rule also flags a Role in the public demo, for example `partner-support`, which has `PowerUserAccess`. If that Role really has the risk, update the number of new findings in that test. If not, the rule is too wide.

**6. Update what readers see:** the risk level table in `docs/how-it-works.md` and `docs/how-it-works.ko.md` (English is fine there too), both guides (`docs/guide.md`, `docs/guide.ko.md`) if a limit changed, and `npm run demo`. Commit the files it changes in `docs/demo` and `docs/img`.

## What we check in a pull request

- **When unsure, say so.** Calling something safe when it is not is the worst mistake this tool can make. If data could not be read, list it as failed to read. If a condition decides, say "when conditions match".
- Every new rule has a case that is flagged and a case that is not.
- Only read commands go to AWS. Never call an API whose answer can hold secrets: `lambda:ListFunctions`, `lambda:GetFunction*`, `ecs:DescribeTaskDefinition`, `ec2:DescribeInstanceAttribute`, `ssm:GetParameter*`, `secretsmanager:GetSecretValue`. A new AWS command also goes into the permission list in both `how-it-works` files.
- No new packages or frameworks. The screen is one file, `view.html`, and follows [DESIGN.md](DESIGN.md) (in Korean).
- If the screen changed, attach light and dark screenshots of the demo.
- No real account numbers, company names, or people's names.

## Build the npm package

`npm run pack` writes `dist/iam-lanternfish-<version>.tgz`. Publish that file, not the repository: `npm publish dist/iam-lanternfish-<version>.tgz`.

`iam-lens` depends on `iam-collect`, which brings in the AWS SDK that this tool never calls. So `tools/pack.mjs` copies only the files the tool imports into `lib/`, with their licenses and a list of sources (`lib/SOURCES.md`), and points the imports at them. The calculation code is not changed. `npm run test:install` checks that the installed package gives the same results as the repository. Run it after updating `iam-lens`: if a new version imports more of the AWS SDK, packing stops with an error.

## Compare with the AWS Policy Simulator

If you can use a real account, this checks the permission calculation against AWS:

```sh
node iam-lanternfish.mjs --profiles my-profile
npm run compare -- --profile my-profile
```

It picks random principals, actions, and resources, and asks AWS about each with `iam:SimulatePrincipalPolicy`, which only reads. It prints counts, action names, and masked ARNs such as `arn:aws:iam::************:role/#1`. Names, account numbers, and resource names are not printed.

| Field | Meaning |
| --- | --- |
| `saidNoButAllowed` | The tool said no and AWS said yes. **This should be 0.** If it is not, please use the private report. |
| `saidYesButDenied` | The tool said yes and AWS said no |
| `notCompared` | Left out, with the reason: `conditional` (the tool answered "when conditions match"), `unresolvedCondition` (AWS denied it, but a condition value was missing), `blockedByScp`, or an AWS error name |

KMS actions and the `sts` actions for entering a Role are never picked. They also depend on the key policy or the trust policy, which the simulator does not check for Roles.

## License

By contributing you agree that your work is released under [AGPL-3.0-or-later](LICENSE).
