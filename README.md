# blast-radius

**Map everything a set of AWS credentials can reach, then draw it.**

You give it four things — an access key, a secret key, a region, and the account ID you
expect those credentials to belong to — and it produces one self-contained HTML report: a
graph of the services the credentials can reach, a sortable table of what was found, and
the headline numbers. It reads what the credentials are *granted*, asks AWS's own policy
simulator what they're *allowed* to do, and does a light read-only probe of the services
that came back allowed.

You can't contain a blast radius you've never measured. This measures it.

## Try the report offline

From a local copy of this repository, run the following command with Python 3.7+.
The demo uses synthetic data and needs no AWS account, credentials or AWS CLI.

```sh
python3 blast_radius.py --selftest
```

Open `blast-radius-selftest.html` in a browser to explore the graph and sortable
table.

## Example report

![example report](docs/example.png)

*A real run against a read-only demo user. The account ID, principal and resource names have
been replaced with placeholders, but the structure, counts and layout are exactly what the
tool produces: a verdict line, the headline numbers, a graph of reachable services sized by
what each one holds, the full reachability table, and the permissions the credentials carry.*

## Why it exists

Most "what can this key do" answers involve installing a security platform or wiring up a
scanning service. This is a single script. Point it at a set of credentials and it hands
you a picture in about a minute.

## What you need for a live report

- **The AWS CLI**, installed and on your PATH. That's the only dependency — it signs the
  requests and speaks every service's protocol so this tool doesn't have to. Install it
  [here](https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html)
  (one tool, no Python packages).
- **Python 3.7+**, which macOS and Linux already have. On Windows, install it from
  [python.org](https://www.python.org/downloads/) once.

You do **not** need to run `aws configure` or set up a profile. You just supply the four
values when it asks.

## Run it

```
python3 blast_radius.py
```

It prompts for the access key, the secret key (hidden), the region, and the expected
account ID. Or pass them as flags / environment variables:

```
export AWS_ACCESS_KEY_ID=AKIA...
export AWS_SECRET_ACCESS_KEY=...
python3 blast_radius.py --region ap-southeast-2 --account 123456789012
```

When it finishes it writes `blast-radius-<account>-<date>.html` and opens it in your
browser.

## The safety gate

The fourth input — the **expected 12-digit account ID** — is a guardrail. Before the tool
does anything else it makes one call (`sts:GetCallerIdentity`) and stops immediately if the
credentials belong to a different account than the one you named. Someone who finds a stray
key and secret but doesn't know which account it's for gets exactly one harmless call and a
hard stop, instead of a turnkey map of the account.

Be clear about what this is: a **deterrent against casual or accidental misuse**, not a
cryptographic control. The script is open source and editable, and the account ID is
technically discoverable by anyone who already has working credentials. It stops the tool
from being point-and-click account reconnaissance for a leaked key; it does not stop someone
determined to read the code. Only ever run it on accounts you are authorised to audit.

## Gentle by design

The tool is built not to trip AWS's rate limits or look like an attack:

- **Read-only, always.** It only ever invokes `List*` / `Describe*` / `Get*` /
  `Simulate*`. That allowlist is asserted on every single call, so the tool can't be edited
  into something that changes state.
- **Passive first.** By default it reads the principal's own IAM policies and asks the
  policy simulator what's allowed, then probes *only* the services that came back allowed —
  which keeps denied calls (the noisy, suspicious kind) close to zero.
- **Paced and capped.** A call budget, a minimum delay with jitter between calls, the AWS
  CLI's adaptive retry, exponential backoff on any throttling, and a per-service
  circuit-breaker that stops the moment a service pushes back.
- **Bounded pagination.** The AWS CLI pages through results for you, which on a large
  account can be a lot of hidden calls. Each probe is capped with `--max-items` (default
  300) so a big account can't turn one probe into a storm; the report marks anything
  truncated with a `+` (for example `300+`).

`--deep` turns on fuller probing (more services, more calls, more denials). `--all-regions`
sweeps every enabled region instead of one (opt-in; the call budget auto-scales). Tune the
pace with `--max-calls`, `--delay` and `--max-resources`.

Reports are written owner-only (`chmod 600` on macOS/Linux) because they list real
resource names. Add `--json PATH` for a machine-readable copy of the same findings.

## Options

```
--region REGION        region for regional services (default us-east-1)
--account ACCOUNT      expected 12-digit account ID (the safety gate)
--access-key / --secret-key / --session-token   credentials (else prompt / env)
--all-regions          sweep every enabled region (opt-in; budget auto-scales)
--deep                 fuller probing (more calls, more denials)
--max-calls N          hard cap on API calls (default 150)
--max-resources N      cap resources fetched per probe (default 300)
--delay SECONDS        minimum time between calls (default 0.25)
--out PATH             where to write the HTML report
--json PATH            also write the raw findings as JSON
--no-open              don't open the report in a browser
--selftest             render from synthetic data and exit
```

## What it looks at

Identity and the principal's own policies (IAM), then a light read of S3, EC2, RDS, Lambda,
DynamoDB, KMS, Secrets Manager, SNS, SQS, CloudFormation, ECS, EKS, SES and CloudTrail —
plus CloudWatch Logs, SSM and the IAM directory under `--deep`. It flags administrator-level
access (root, or an Allow on `Action:*` / `Resource:*`) prominently, because that means the
blast radius is the whole account and the map is only what happened to be running. When a
credential is so tightly scoped that it can't even enumerate its own permissions, the tool
says so plainly rather than pretending it found nothing.

## Notes

- By default it maps the single region you supply; add `--all-regions` to sweep every
  enabled region in one run.
- Reachability is inferred from IAM policy and the simulator plus a light probe; it is an
  audit aid, not a guarantee of every possible access path.
- These are well-understood IAM concepts (policy evaluation, least privilege, credential
  scope) packaged into one convenient script — nothing here is novel or proprietary.

## About

A personal open-source tool by Rob Linton ([roblinton.com](https://roblinton.com)). I work
on data governance at Senetas; this is my own weekend project, not a Senetas product, and
it makes no claims about any product. Apache-2.0 licensed — see [LICENSE](LICENSE).
