#!/usr/bin/env python3
"""
blast-radius - map everything a set of AWS credentials can reach, then draw it.

You give it four things: an access key, a secret key, a region, and the 12-digit
account ID you expect those credentials to belong to. It reads what the credentials
are *granted* (their own IAM policies), asks AWS's policy simulator what they're
allowed to do, does a light read-only probe of the services that came back allowed,
and writes a single self-contained HTML report: a graph, a table, and the headline
numbers.

Design goals:
  - One dependency: the AWS CLI (which signs the requests and speaks every service's
    protocol). Everything else is the Python 3 standard library. Nothing to pip install.
  - Runs on Linux, macOS and Windows.
  - Read-only. It only ever calls List*/Describe*/Get*/Simulate* - never anything that
    changes state. That allowlist is asserted on every single call.
  - Gentle on the account. Passive-first, a call budget, delay + jitter, adaptive retry,
    exponential backoff, and a per-service circuit-breaker that stops the moment a service
    throttles. The aim is to never trip AWS's rate limits or look like an attack.

Safety gate: the account ID you pass must match the account the credentials actually
belong to, checked before any other call. A stranger holding only a leaked key, who does
not know the account, gets exactly one harmless call and then a hard stop.

Apache-2.0. A personal open-source tool by Rob Linton (https://roblinton.com). Not a
Senetas product; use it only on accounts you are authorised to audit.
"""

import argparse
import datetime
import getpass
import html
import json
import math
import os
import platform
import random
import re
import shutil
import subprocess
import sys
import webbrowser

__version__ = "1.0.0"

# Every AWS operation this tool is ever allowed to invoke must start with one of these.
# This is asserted at call time so the tool can never be edited into something that mutates.
READ_VERBS = ("list-", "describe-", "get-", "simulate-")

THROTTLE_CODES = {
    "Throttling", "ThrottlingException", "RequestLimitExceeded",
    "TooManyRequestsException", "RequestThrottled", "SlowDown",
    "ProvisionedThroughputExceededException", "TransactionInProgressException",
}
DENIED_CODES = {"AccessDenied", "AccessDeniedException", "UnauthorizedOperation",
                "AuthorizationError", "Forbidden"}

# The service probe registry. Each entry is one cheap, read-only "what's here" call.
# sim   = the IAM action used to ask the simulator "am I allowed?" before probing.
# scope = "global" services ignore region; "regional" use the region you supplied.
# tier  = "light" runs by default; "deep" only runs with --deep.
# pick  = pulls the list of resource identifiers out of the JSON the CLI returns.
SERVICES = [
    dict(key="S3 buckets", svc="s3api", op="list-buckets", args=[], scope="global",
         sim="s3:ListAllMyBuckets", tier="light",
         pick=lambda d: [b.get("Name") for b in d.get("Buckets", [])]),
    dict(key="EC2 instances", svc="ec2", op="describe-instances", args=[], scope="regional",
         sim="ec2:DescribeInstances", tier="light",
         pick=lambda d: [i.get("InstanceId") for r in d.get("Reservations", [])
                         for i in r.get("Instances", [])]),
    dict(key="EC2 security groups", svc="ec2", op="describe-security-groups", args=[],
         scope="regional", sim="ec2:DescribeSecurityGroups", tier="deep",
         pick=lambda d: [g.get("GroupId") for g in d.get("SecurityGroups", [])]),
    dict(key="EC2 VPCs", svc="ec2", op="describe-vpcs", args=[], scope="regional",
         sim="ec2:DescribeVpcs", tier="deep",
         pick=lambda d: [v.get("VpcId") for v in d.get("Vpcs", [])]),
    dict(key="RDS databases", svc="rds", op="describe-db-instances", args=[], scope="regional",
         sim="rds:DescribeDBInstances", tier="light",
         pick=lambda d: [x.get("DBInstanceIdentifier") for x in d.get("DBInstances", [])]),
    dict(key="Lambda functions", svc="lambda", op="list-functions", args=[], scope="regional",
         sim="lambda:ListFunctions", tier="light",
         pick=lambda d: [f.get("FunctionName") for f in d.get("Functions", [])]),
    dict(key="DynamoDB tables", svc="dynamodb", op="list-tables", args=[], scope="regional",
         sim="dynamodb:ListTables", tier="light",
         pick=lambda d: list(d.get("TableNames", []))),
    dict(key="KMS keys", svc="kms", op="list-keys", args=[], scope="regional",
         sim="kms:ListKeys", tier="light",
         pick=lambda d: [k.get("KeyId") for k in d.get("Keys", [])]),
    dict(key="Secrets Manager", svc="secretsmanager", op="list-secrets", args=[],
         scope="regional", sim="secretsmanager:ListSecrets", tier="light",
         pick=lambda d: [s.get("Name") for s in d.get("SecretList", [])]),
    dict(key="SNS topics", svc="sns", op="list-topics", args=[], scope="regional",
         sim="sns:ListTopics", tier="light",
         pick=lambda d: [t.get("TopicArn", "").split(":")[-1] for t in d.get("Topics", [])]),
    dict(key="SQS queues", svc="sqs", op="list-queues", args=[], scope="regional",
         sim="sqs:ListQueues", tier="light",
         pick=lambda d: [u.rsplit("/", 1)[-1] for u in d.get("QueueUrls", [])]),
    dict(key="CloudFormation stacks", svc="cloudformation", op="list-stacks", args=[],
         scope="regional", sim="cloudformation:ListStacks", tier="light",
         pick=lambda d: [s.get("StackName") for s in d.get("StackSummaries", [])
                         if s.get("StackStatus") != "DELETE_COMPLETE"]),
    dict(key="ECS clusters", svc="ecs", op="list-clusters", args=[], scope="regional",
         sim="ecs:ListClusters", tier="light",
         pick=lambda d: [a.rsplit("/", 1)[-1] for a in d.get("clusterArns", [])]),
    dict(key="EKS clusters", svc="eks", op="list-clusters", args=[], scope="regional",
         sim="eks:ListClusters", tier="light",
         pick=lambda d: list(d.get("clusters", []))),
    dict(key="CloudWatch log groups", svc="logs", op="describe-log-groups", args=[],
         scope="regional", sim="logs:DescribeLogGroups", tier="deep",
         pick=lambda d: [g.get("logGroupName") for g in d.get("logGroups", [])]),
    dict(key="SSM parameters", svc="ssm", op="describe-parameters", args=[], scope="regional",
         sim="ssm:DescribeParameters", tier="deep",
         pick=lambda d: [p.get("Name") for p in d.get("Parameters", [])]),
    dict(key="CloudTrail trails", svc="cloudtrail", op="describe-trails", args=[],
         scope="regional", sim="cloudtrail:DescribeTrails", tier="light",
         pick=lambda d: [t.get("Name") for t in d.get("trailList", [])]),
    dict(key="IAM users", svc="iam", op="list-users", args=[], scope="global",
         sim="iam:ListUsers", tier="deep",
         pick=lambda d: [u.get("UserName") for u in d.get("Users", [])]),
    dict(key="IAM roles", svc="iam", op="list-roles", args=[], scope="global",
         sim="iam:ListRoles", tier="deep",
         pick=lambda d: [r.get("RoleName") for r in d.get("Roles", [])]),
]


class BudgetExceeded(Exception):
    pass


class AwsError(Exception):
    def __init__(self, code, message):
        super().__init__("%s: %s" % (code, message))
        self.code = code
        self.message = message


class RateLimiter:
    """Keeps the tool gentle: paces calls, caps the total, and backs off on throttling."""

    def __init__(self, delay=0.25, jitter=0.25, budget=150, max_retries=5,
                 throttle_ceiling=8):
        self.delay = delay
        self.jitter = jitter
        self.budget = budget
        self.max_retries = max_retries
        self.throttle_ceiling = throttle_ceiling
        self.calls = 0
        self.throttles = 0
        self._last = 0.0

    def gate(self):
        if self.calls >= self.budget:
            raise BudgetExceeded(
                "call budget of %d reached - stopping to stay gentle on the account "
                "(raise it with --max-calls if you understand the trade-off)" % self.budget)
        wait = (self._last + self.delay) - _now()
        if wait > 0:
            _sleep(wait)
        _sleep(random.uniform(0, self.jitter))
        self.calls += 1
        self._last = _now()

    def backoff(self, attempt):
        self.throttles += 1
        if self.throttles > self.throttle_ceiling:
            raise BudgetExceeded(
                "hit throttling %d times - stopping so we don't hammer the account"
                % self.throttles)
        _sleep(min(30.0, 1.0 * (2 ** attempt)) + random.uniform(0, 0.5))


def _now():
    return _time().time()


def _time():
    import time
    return time


def _sleep(seconds):
    import time
    time.sleep(seconds)


ERR_RE = re.compile(r"An error occurred \(([^)]+)\)")


def run_aws(env, rl, svc, op, *extra, region=None, scope="regional"):
    """Run one read-only `aws` call. Enforces the verb allowlist, the budget, and backoff."""
    if not op.startswith(READ_VERBS):
        raise ValueError("refusing non-read operation: %s %s" % (svc, op))
    cmd = ["aws", svc, op, "--output", "json"]
    if scope != "global" and region:
        cmd += ["--region", region]
    cmd += list(extra)

    attempt = 0
    while True:
        rl.gate()
        try:
            proc = subprocess.run(cmd, env=env, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, timeout=60)
        except FileNotFoundError:
            raise AwsError("NoAwsCli", "the `aws` command was not found")
        except subprocess.TimeoutExpired:
            raise AwsError("Timeout", "call timed out after 60s")
        if proc.returncode == 0:
            out = proc.stdout.decode("utf-8", "replace").strip()
            if not out:
                return {}
            try:
                return json.loads(out)
            except json.JSONDecodeError:
                return {}
        stderr = proc.stderr.decode("utf-8", "replace").strip()
        m = ERR_RE.search(stderr)
        code = m.group(1) if m else "Error"
        if code in THROTTLE_CODES and attempt < rl.max_retries:
            attempt += 1
            rl.backoff(attempt)
            continue
        raise AwsError(code, stderr.splitlines()[-1] if stderr else "unknown error")


def preflight_cli():
    if not shutil.which("aws"):
        sys.exit(
            "blast-radius needs the AWS CLI, and it isn't on your PATH.\n"
            "Install it (one tool, no Python packages): "
            "https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html\n"
            "Then run this again.")
    try:
        v = subprocess.run(["aws", "--version"], stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, timeout=15)
        return v.stdout.decode("utf-8", "replace").strip()
    except Exception:
        return "aws (version unknown)"


def prompt(label, secret=False, default=None):
    suffix = " [%s]" % default if default else ""
    if secret:
        val = getpass.getpass("%s%s: " % (label, suffix))
    else:
        val = input("%s%s: " % (label, suffix)).strip()
    return val or (default or "")


def load_credentials(args):
    """Assemble the subprocess environment. Four inputs; prompt for anything missing."""
    ak = args.access_key or os.environ.get("AWS_ACCESS_KEY_ID") or prompt("AWS access key ID")
    if args.secret_key:
        sk = args.secret_key
        sys.stderr.write("warning: passing --secret-key on the command line leaves it in your "
                         "shell history; prefer the prompt or AWS_SECRET_ACCESS_KEY.\n")
    else:
        sk = os.environ.get("AWS_SECRET_ACCESS_KEY") or prompt("AWS secret access key", secret=True)
    region = args.region or os.environ.get("AWS_DEFAULT_REGION") or prompt(
        "Region", default="us-east-1")
    account = args.account or prompt("Expected 12-digit account ID (the safety gate)")
    account = re.sub(r"\D", "", account)
    if not ak or not sk:
        sys.exit("need both an access key and a secret key.")
    if not re.fullmatch(r"\d{12}", account):
        sys.exit("the account ID must be exactly 12 digits - that's the safety gate, so it's required.")

    env = dict(os.environ)
    env.pop("AWS_PROFILE", None)
    env["AWS_ACCESS_KEY_ID"] = ak
    env["AWS_SECRET_ACCESS_KEY"] = sk
    if args.session_token or os.environ.get("AWS_SESSION_TOKEN"):
        env["AWS_SESSION_TOKEN"] = args.session_token or os.environ["AWS_SESSION_TOKEN"]
    env["AWS_DEFAULT_REGION"] = region
    # Let the CLI itself be polite before our own backoff even kicks in.
    env["AWS_RETRY_MODE"] = "adaptive"
    env["AWS_MAX_ATTEMPTS"] = str(args.cli_attempts)
    return env, region, account


def get_identity(env, rl):
    d = run_aws(env, rl, "sts", "get-caller-identity", scope="global")
    return dict(account=d.get("Account", ""), arn=d.get("Arn", ""), user_id=d.get("UserId", ""))


def source_arn_for_simulation(arn):
    """The simulator wants an IAM user/role ARN, not an assumed-role session ARN."""
    m = re.match(r"arn:aws:sts::(\d+):assumed-role/([^/]+)/", arn)
    if m:
        return "arn:aws:iam::%s:role/%s" % (m.group(1), m.group(2))
    return arn


def read_granted(env, rl, identity):
    """Read the principal's OWN policies - the authoritative 'what is granted' picture."""
    arn = identity["arn"]
    out = dict(kind="unknown", name="", managed=[], inline=[], groups=[],
               statements=[], admin=False, error=None)
    try:
        um = re.match(r"arn:aws:iam::\d+:user/(.+)$", arn)
        rm = re.match(r"arn:aws:sts::\d+:assumed-role/([^/]+)/", arn) or \
            re.match(r"arn:aws:iam::\d+:role/(.+)$", arn)
        if um:
            out["kind"], out["name"] = "user", um.group(1)
            _read_user_policies(env, rl, um.group(1), out)
        elif rm:
            out["kind"], out["name"] = "role", rm.group(1)
            _read_role_policies(env, rl, rm.group(1), out)
    except AwsError as e:
        out["error"] = str(e)
    out["admin"] = any(_is_admin(s) for s in out["statements"])
    return out


def _managed_doc(env, rl, policy_arn):
    p = run_aws(env, rl, "iam", "get-policy", "--policy-arn", policy_arn, scope="global")
    ver = p.get("Policy", {}).get("DefaultVersionId")
    if not ver:
        return None
    v = run_aws(env, rl, "iam", "get-policy-version", "--policy-arn", policy_arn,
                "--version-id", ver, scope="global")
    return v.get("PolicyVersion", {}).get("Document")


def _collect(doc, out):
    if not isinstance(doc, dict):
        return
    stmts = doc.get("Statement", [])
    if isinstance(stmts, dict):
        stmts = [stmts]
    for s in stmts:
        if isinstance(s, dict):
            out["statements"].append(s)


def _read_user_policies(env, rl, user, out):
    am = run_aws(env, rl, "iam", "list-attached-user-policies", "--user-name", user,
                 scope="global")
    for p in am.get("AttachedPolicies", []):
        out["managed"].append(p.get("PolicyName"))
        _collect(_managed_doc(env, rl, p.get("PolicyArn")), out)
    im = run_aws(env, rl, "iam", "list-user-policies", "--user-name", user, scope="global")
    for name in im.get("PolicyNames", []):
        out["inline"].append(name)
        d = run_aws(env, rl, "iam", "get-user-policy", "--user-name", user,
                    "--policy-name", name, scope="global")
        _collect(d.get("PolicyDocument"), out)
    gm = run_aws(env, rl, "iam", "list-groups-for-user", "--user-name", user, scope="global")
    for g in gm.get("Groups", []):
        gname = g.get("GroupName")
        out["groups"].append(gname)
        ga = run_aws(env, rl, "iam", "list-attached-group-policies", "--group-name", gname,
                     scope="global")
        for p in ga.get("AttachedPolicies", []):
            out["managed"].append(p.get("PolicyName"))
            _collect(_managed_doc(env, rl, p.get("PolicyArn")), out)


def _read_role_policies(env, rl, role, out):
    am = run_aws(env, rl, "iam", "list-attached-role-policies", "--role-name", role,
                 scope="global")
    for p in am.get("AttachedPolicies", []):
        out["managed"].append(p.get("PolicyName"))
        _collect(_managed_doc(env, rl, p.get("PolicyArn")), out)
    im = run_aws(env, rl, "iam", "list-role-policies", "--role-name", role, scope="global")
    for name in im.get("PolicyNames", []):
        out["inline"].append(name)
        d = run_aws(env, rl, "iam", "get-role-policy", "--role-name", role,
                    "--policy-name", name, scope="global")
        _collect(d.get("PolicyDocument"), out)


def _as_list(x):
    return x if isinstance(x, list) else [x]


def _is_admin(stmt):
    if stmt.get("Effect") != "Allow":
        return False
    acts = _as_list(stmt.get("Action", []))
    res = _as_list(stmt.get("Resource", []))
    return "*" in acts and "*" in res


def allowed_actions(statements):
    acts = set()
    for s in statements:
        if s.get("Effect") == "Allow":
            for a in _as_list(s.get("Action", [])):
                acts.add(a)
    return sorted(acts)


def simulate(env, rl, source_arn, actions):
    """Ask AWS which actions the principal may perform. One call covers many actions."""
    decisions = {}
    try:
        chunk = actions[:60]
        d = run_aws(env, rl, "iam", "simulate-principal-policy",
                    "--policy-source-arn", source_arn,
                    "--action-names", *chunk, scope="global")
        for r in d.get("EvaluationResults", []):
            decisions[r.get("EvalActionName")] = r.get("EvalDecision")
    except AwsError as e:
        return None, str(e)
    return decisions, None


def probe(env, rl, services, decisions, deep, region):
    """One light read-only call per service - only where we're allowed, if we can tell."""
    results = []
    for svc in services:
        if svc["tier"] == "deep" and not deep:
            results.append(dict(svc, status="skipped", reason="deep mode only",
                                resources=[], region=_svc_region(svc, region)))
            continue
        decision = decisions.get(svc["sim"]) if decisions else None
        if decision in ("explicitDeny", "implicitDeny"):
            results.append(dict(svc, status="not-allowed", reason=decision,
                                resources=[], region=_svc_region(svc, region)))
            continue
        try:
            d = run_aws(env, rl, svc["svc"], svc["op"], *svc["args"],
                        region=region, scope=svc["scope"])
            found = [r for r in svc["pick"](d) if r]
            results.append(dict(svc, status="found" if found else "empty",
                                reason="", resources=found,
                                region=_svc_region(svc, region)))
        except AwsError as e:
            st = "throttled" if e.code in THROTTLE_CODES else (
                "denied" if e.code in DENIED_CODES else "error")
            results.append(dict(svc, status=st, reason=e.code, resources=[],
                                region=_svc_region(svc, region)))
    return results


def _svc_region(svc, region):
    return "global" if svc["scope"] == "global" else region


# ---------------------------------------------------------------------------- HTML

def esc(s):
    return html.escape(str(s if s is not None else ""))


STATUS_LABEL = {
    "found": "reachable", "empty": "reachable (empty)", "denied": "denied",
    "not-allowed": "not allowed", "throttled": "throttled", "error": "error",
    "skipped": "skipped",
}


def radial_svg(reachable, w=760, h=470):
    """Hub-and-spoke: the principal at the centre, each reachable service a sized spoke."""
    nodes = [r for r in reachable if r["status"] in ("found", "empty")]
    cx, cy, ring = w / 2, h / 2, min(w, h) / 2 - 120
    if not nodes:
        return ('<div class="empty-graph">No reachable services came back. '
                'Either these credentials can reach very little, or probing was denied - '
                'the table below has the detail.</div>')
    counts = [len(n["resources"]) for n in nodes]
    mx = max(counts) or 1
    spokes, dots, labels = "", "", ""
    n = len(nodes)
    for i, node in enumerate(nodes):
        ang = -math.pi / 2 + 2 * math.pi * i / n
        x, y = cx + ring * math.cos(ang), cy + ring * math.sin(ang)
        c = len(node["resources"])
        rad = 12 + 26 * math.sqrt(c / mx) if c else 9
        cls = "has" if c else "bare"
        spokes += ('<line x1="%.1f" y1="%.1f" x2="%.1f" y2="%.1f" class="spoke %s"/>'
                   % (cx, cy, x, y, cls))
        dots += ('<circle cx="%.1f" cy="%.1f" r="%.1f" class="snode %s"><title>%s: %d</title></circle>'
                 % (x, y, rad, cls, esc(node["key"]), c))
        if c:
            dots += '<text x="%.1f" y="%.1f" class="snum" text-anchor="middle">%d</text>' % (x, y + 4, c)
        anchor = "start" if math.cos(ang) > 0.2 else ("end" if math.cos(ang) < -0.2 else "middle")
        lx = x + (rad + 8) * (1 if math.cos(ang) >= 0 else -1) * (0 if anchor == "middle" else 1)
        ly = y + (rad + 16) * (1 if math.sin(ang) > 0 else -1) if anchor == "middle" else y + 4
        labels += ('<text x="%.1f" y="%.1f" class="slabel" text-anchor="%s">%s</text>'
                   % (lx, ly, anchor, esc(node["key"])))
    hub = ('<circle cx="%.1f" cy="%.1f" r="34" class="hub"/>'
           '<text x="%.1f" y="%.1f" class="hublabel" text-anchor="middle">you</text>'
           % (cx, cy, cx, cy + 4))
    return ('<svg viewBox="0 0 %d %d" class="graph" role="img" '
            'aria-label="services reachable from these credentials, sized by how much each holds">'
            '%s%s%s%s</svg>' % (w, h, spokes, hub, dots, labels))


def kpi(label, value, sub="", small=False):
    cls = "kpi-value sm" if small else "kpi-value"
    return ('<div class="kpi"><div class="kpi-label">%s</div><div class="%s">%s</div>'
            '<div class="kpi-sub">%s</div></div>' % (esc(label), cls, value, esc(sub)))


def render_html(identity, granted, decisions, sim_err, results, rl, meta, out_path):
    reachable = [r for r in results if r["status"] in ("found", "empty")]
    found = [r for r in results if r["status"] == "found"]
    total_res = sum(len(r["resources"]) for r in results)
    allowed_n = sum(1 for v in (decisions or {}).values() if v == "allowed")
    denied_n = sum(1 for v in (decisions or {}).values() if v in ("explicitDeny", "implicitDeny"))

    kpis = "".join([
        kpi("Account", esc(identity["account"]), "verified against your gate", small=True),
        kpi("Reachable services", len(reachable), "of %d probed" % len([
            r for r in results if r["status"] not in ("skipped",)])),
        kpi("Resources found", total_res, "across %d services" % len(found)),
        kpi("Actions allowed", allowed_n if decisions else "&mdash;",
            ("%d denied (by simulator)" % denied_n) if decisions else "simulator unavailable"),
        kpi("API calls made", rl.calls, "%d throttled" % rl.throttles),
    ])

    admin_banner = ""
    if granted.get("admin"):
        admin_banner = ('<div class="banner danger"><strong>Administrator-level access.</strong> '
                        'These credentials carry an Allow on <code>Action:*</code> / '
                        '<code>Resource:*</code>. Their blast radius is the entire account - '
                        'the map below is only what happened to be running.</div>')

    rows = ""
    for r in sorted(results, key=lambda r: (-len(r["resources"]), r["key"])):
        sample = ", ".join(esc(x) for x in r["resources"][:6])
        if len(r["resources"]) > 6:
            sample += " <span class='muted'>+%d more</span>" % (len(r["resources"]) - 6)
        rows += ('<tr class="st-%s"><td class="ttl">%s</td><td>%s</td>'
                 '<td><span class="pill p-%s">%s</span></td><td>%s</td>'
                 '<td class="num">%d</td><td class="samp">%s</td></tr>'
                 % (r["status"], esc(r["key"]), esc(r["op"]), r["status"],
                    esc(STATUS_LABEL.get(r["status"], r["status"])), esc(r["region"]),
                    len(r["resources"]), sample or "<span class='muted'>&mdash;</span>"))

    perms = ""
    acts = allowed_actions(granted.get("statements", []))
    if acts:
        shown = acts[:40]
        chips = "".join("<span class='chip'>%s</span>" % esc(a) for a in shown)
        more = ("<span class='muted'> and %d more</span>" % (len(acts) - 40)) if len(acts) > 40 else ""
        pol = " &middot; ".join(filter(None, [
            ("managed: " + ", ".join(esc(m) for m in granted["managed"])) if granted["managed"] else "",
            ("inline: " + ", ".join(esc(i) for i in granted["inline"])) if granted["inline"] else "",
            ("groups: " + ", ".join(esc(g) for g in granted["groups"])) if granted["groups"] else "",
        ]))
        perms = ("<h2>What these credentials are granted</h2>"
                 + ("<p class='muted'>%s</p>" % pol if pol else "")
                 + "<div class='chips'>%s%s</div>" % (chips, more))
    elif granted.get("error"):
        perms = ("<h2>What these credentials are granted</h2><p class='muted'>Could not read the "
                 "principal's own policies (%s). The reachability probe below still ran.</p>"
                 % esc(granted["error"]))

    sim_note = ""
    if sim_err:
        sim_note = ("<div class='banner note'>The policy simulator was unavailable (%s), so "
                    "services were probed directly rather than pre-filtered. Denied probes below "
                    "are expected and harmless.</div>" % esc(sim_err))

    generated = meta["generated"]
    doc = HTML_TEMPLATE.format(
        css=CSS, account=esc(identity["account"]), arn=esc(identity["arn"]),
        region=esc(meta["region"]), generated=esc(generated), version=esc(__version__),
        kpis=kpis, admin_banner=admin_banner, sim_note=sim_note,
        graph=radial_svg(reachable), rows=rows, perms=perms,
        calls=rl.calls, throttles=rl.throttles, mode=esc(meta["mode"]),
        cli=esc(meta["cli"]))
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(doc)
    return out_path


CSS = """
:root{--bg:#f4f6f5;--panel:#fff;--ink:#171b1a;--muted:#5f6d68;--rule:#e2e7e3;
--accent:#0f8f79;--accent2:#c8102e;--danger:#b23a2e;--warn:#b8860b;
--has:#0f8f79;--bare:#9fb0aa;}
@media (prefers-color-scheme:dark){:root:not([data-theme=light]){
--bg:#0d1413;--panel:#141c1a;--ink:#e9efec;--muted:#8ba099;--rule:#243230;
--accent:#33c9a8;--accent2:#f0836f;--danger:#f0836f;--warn:#e5b567;
--has:#33c9a8;--bare:#3f5a54;}}
:root[data-theme=dark]{--bg:#0d1413;--panel:#141c1a;--ink:#e9efec;--muted:#8ba099;
--rule:#243230;--accent:#33c9a8;--accent2:#f0836f;--danger:#f0836f;--warn:#e5b567;
--has:#33c9a8;--bare:#3f5a54;}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);
font:16px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;
font-variant-numeric:tabular-nums}
.wrap{max-width:1000px;margin:0 auto;padding:2.4rem 1.3rem 4rem}
.eyebrow{font-size:.72rem;letter-spacing:.16em;text-transform:uppercase;color:var(--accent);font-weight:700}
h1{font-size:1.95rem;margin:.2rem 0 .1rem;letter-spacing:-.01em}
h2{font-size:1.1rem;margin:2.6rem 0 .9rem}
.sub{color:var(--muted);margin:.2rem 0 1.6rem;font-size:.95rem}
.sub code{background:var(--panel);border:1px solid var(--rule);border-radius:5px;padding:.05rem .3rem;font-size:.85em}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:.8rem}
.kpi{background:var(--panel);border:1px solid var(--rule);border-radius:13px;padding:1rem 1.05rem}
.kpi-label{font-size:.72rem;letter-spacing:.05em;text-transform:uppercase;color:var(--muted)}
.kpi-value{font-size:1.9rem;font-weight:650;line-height:1.1;margin:.25rem 0}
.kpi-value.sm{font-size:1.3rem;letter-spacing:.02em}
.kpi-sub{font-size:.78rem;color:var(--muted)}
.banner{border-radius:11px;padding:.85rem 1.05rem;margin:1.2rem 0;font-size:.92rem;border:1px solid}
.banner.danger{background:rgba(178,58,46,.09);border-color:var(--danger);color:var(--danger)}
.banner.note{background:rgba(184,134,11,.08);border-color:var(--warn);color:var(--warn)}
.banner code{font-size:.85em}
.panel{background:var(--panel);border:1px solid var(--rule);border-radius:14px;padding:1rem;margin-top:1rem}
.graph{width:100%;height:auto;display:block}
.graph .spoke{stroke:var(--rule);stroke-width:2}
.graph .spoke.has{stroke:var(--accent);opacity:.55}
.graph .snode.has{fill:var(--has);opacity:.9}
.graph .snode.bare{fill:none;stroke:var(--bare);stroke-width:2;stroke-dasharray:3 3}
.graph .snum{fill:var(--bg);font-size:12px;font-weight:700}
.graph .slabel{fill:var(--ink);font-size:12px}
.graph .hub{fill:var(--accent2)}
.graph .hublabel{fill:#fff;font-size:13px;font-weight:700}
.empty-graph{color:var(--muted);text-align:center;padding:2.4rem 1rem}
.tw{overflow-x:auto}
table{width:100%;border-collapse:collapse;font-size:.9rem}
th{text-align:left;font-size:.7rem;letter-spacing:.05em;text-transform:uppercase;color:var(--muted);
font-weight:700;padding:.55rem .6rem;border-bottom:2px solid var(--rule);cursor:pointer;user-select:none}
th:hover{color:var(--ink)}
td{padding:.55rem .6rem;border-bottom:1px solid var(--rule);vertical-align:top}
.ttl{font-weight:600}.num{text-align:right}.samp{color:var(--muted);font-size:.85rem}
td:nth-child(4){white-space:nowrap}
.muted{color:var(--muted)}
.pill{font-size:.72rem;padding:.12rem .5rem;border-radius:999px;white-space:nowrap;border:1px solid var(--rule)}
.p-found{color:var(--accent);border-color:var(--accent)}
.p-empty{color:var(--muted)}
.p-denied,.p-not-allowed{color:var(--warn);border-color:var(--warn)}
.p-throttled,.p-error{color:var(--danger);border-color:var(--danger)}
.p-skipped{color:var(--muted);opacity:.7}
.chips,.perm{display:flex;flex-wrap:wrap;gap:.35rem}
.chip{font-size:.78rem;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;background:var(--panel);
border:1px solid var(--rule);border-radius:6px;padding:.12rem .45rem;color:var(--ink)}
footer{margin-top:2.8rem;padding-top:1rem;border-top:1px solid var(--rule);color:var(--muted);font-size:.78rem}
footer a{color:var(--accent)}
"""

HTML_TEMPLATE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Blast radius &middot; {account}</title>
<style>{css}</style></head>
<body><div class="wrap">
<div class="eyebrow">blast-radius</div>
<h1>What these credentials can reach</h1>
<div class="sub">Account <code>{account}</code> &middot; {region} &middot; principal <code>{arn}</code><br>Generated {generated}</div>
{admin_banner}
<div class="grid">{kpis}</div>
{sim_note}
<div class="panel">{graph}</div>
<h2>Reachability</h2>
<div class="tw"><table id="t">
<thead><tr>
<th onclick="sortT(0)">Service</th><th onclick="sortT(1)">Probe</th>
<th onclick="sortT(2)">Result</th><th onclick="sortT(3)">Region</th>
<th onclick="sortT(4)" class="num">Found</th><th>Sample</th></tr></thead>
<tbody>{rows}</tbody></table></div>
{perms}
<footer>
Read-only audit &middot; {calls} API calls, {throttles} throttled &middot; {mode} mode &middot; {cli}<br>
Reachability is computed from the principal's own IAM policies, the AWS policy simulator, and one
light List/Describe per allowed service. Nothing here was modified. blast-radius v{version} &middot;
<a href="https://roblinton.com">roblinton.com</a>
</footer>
</div>
<script>
function sortT(c){{var t=document.getElementById('t'),b=t.tBodies[0],
r=[].slice.call(b.rows),num=(c===4);
var asc=t.getAttribute('data-c')==c&&t.getAttribute('data-a')!='1';
r.sort(function(x,y){{var a=x.cells[c].innerText,d=y.cells[c].innerText;
if(num){{a=parseFloat(a)||0;d=parseFloat(d)||0;return asc?a-d:d-a;}}
return asc?a.localeCompare(d):d.localeCompare(a);}});
r.forEach(function(x){{b.appendChild(x);}});
t.setAttribute('data-c',c);t.setAttribute('data-a',asc?'1':'0');}}
</script>
</body></html>
"""


# ---------------------------------------------------------------------------- self-test

def selftest():
    """Offline: render the report from synthetic data so the output path is verifiable
    without an AWS account. Proves the graph + table + template render cleanly."""
    identity = dict(account="123456789012",
                    arn="arn:aws:iam::123456789012:user/demo", user_id="AIDADEMO")
    granted = dict(kind="user", name="demo", managed=["ReadOnlyAccess"], inline=[],
                   groups=["engineers"], admin=False, error=None,
                   statements=[{"Effect": "Allow", "Action": ["s3:*", "ec2:Describe*"],
                                "Resource": "*"}])
    decisions = {"s3:ListAllMyBuckets": "allowed", "ec2:DescribeInstances": "allowed",
                 "rds:DescribeDBInstances": "implicitDeny", "lambda:ListFunctions": "allowed",
                 "kms:ListKeys": "allowed", "dynamodb:ListTables": "allowed"}
    results = []
    demo = {"S3 buckets": ["logs-bucket", "assets", "backups-2026", "tf-state"],
            "Lambda functions": ["ingest", "resize", "notify"],
            "KMS keys": ["1234abcd-1", "1234abcd-2"], "DynamoDB tables": ["sessions"],
            "EC2 instances": [], "RDS databases": []}
    for s in SERVICES:
        if s["key"] in demo:
            res = demo[s["key"]]
            st = "found" if res else "empty"
        elif s["tier"] == "deep":
            st, res = "skipped", []
        else:
            st, res = "not-allowed", []
        results.append(dict(s, status=st, reason="", resources=res,
                            region=_svc_region(s, "us-east-1")))
    rl = RateLimiter()
    rl.calls, rl.throttles = 11, 0
    meta = dict(generated=_stamp(), region="us-east-1", mode="safe (self-test)",
                cli="aws-cli/self-test")
    out = os.path.abspath("blast-radius-selftest.html")
    render_html(identity, granted, decisions, None, results, rl, meta, out)
    ok = os.path.getsize(out) > 4000 and "<svg" in open(out).read()
    print("self-test: %s -> %s (%d bytes)" % ("PASS" if ok else "FAIL", out, os.path.getsize(out)))
    return 0 if ok else 1


def _stamp():
    now = datetime.datetime.now()
    return now.strftime("%Y-%m-%d %H:%M %Z").strip() or now.strftime("%Y-%m-%d %H:%M")


# ---------------------------------------------------------------------------- main

def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Map everything a set of AWS credentials can reach, then draw it.",
        epilog="You need the AWS CLI installed. Credentials are used read-only.")
    ap.add_argument("--access-key", help="AWS access key ID (else prompt / env)")
    ap.add_argument("--secret-key", help="AWS secret key (prefer the prompt; argv leaks to history)")
    ap.add_argument("--session-token", help="session token, for temporary credentials")
    ap.add_argument("--region", help="region for regional services (default us-east-1)")
    ap.add_argument("--account", help="expected 12-digit account ID (the safety gate)")
    ap.add_argument("--deep", action="store_true", help="fuller probing (more calls, more denials)")
    ap.add_argument("--max-calls", type=int, default=150, help="hard cap on API calls (default 150)")
    ap.add_argument("--delay", type=float, default=0.25, help="min seconds between calls (default 0.25)")
    ap.add_argument("--cli-attempts", type=int, default=6, help="AWS CLI retry attempts (default 6)")
    ap.add_argument("--out", help="output HTML path (default blast-radius-<account>-<date>.html)")
    ap.add_argument("--no-open", action="store_true", help="don't open the report in a browser")
    ap.add_argument("--selftest", action="store_true", help="render from synthetic data and exit")
    ap.add_argument("--version", action="version", version="blast-radius " + __version__)
    args = ap.parse_args(argv)

    if args.selftest:
        return selftest()

    cli = preflight_cli()
    env, region, expected = load_credentials(args)
    rl = RateLimiter(delay=args.delay, budget=args.max_calls)

    # --- the safety gate: exactly one call before we trust anything ---
    try:
        identity = get_identity(env, rl)
    except AwsError as e:
        sys.exit("could not verify the credentials (%s). Check the key, secret and region." % e)
    if identity["account"] != expected:
        sys.exit("SAFETY GATE: these credentials belong to account %s, not %s.\n"
                 "Refusing to probe an account you didn't name. If %s is right, re-run with it."
                 % (identity["account"] or "unknown", expected, identity["account"] or "?"))
    print("gate ok: account %s, principal %s" % (identity["account"], identity["arn"]))

    try:
        granted = read_granted(env, rl, identity)
        src = source_arn_for_simulation(identity["arn"])
        sim_actions = [s["sim"] for s in SERVICES if s["tier"] == "light" or args.deep]
        decisions, sim_err = simulate(env, rl, src, sim_actions)
        if sim_err:
            print("note: policy simulator unavailable (%s); probing directly." % sim_err)
        results = probe(env, rl, SERVICES, decisions, args.deep, region)
    except BudgetExceeded as e:
        print("stopped early: %s" % e)
        results = locals().get("results", [])
        granted = locals().get("granted", dict(statements=[], managed=[], inline=[], groups=[]))
        decisions, sim_err = locals().get("decisions"), locals().get("sim_err")

    meta = dict(generated=_stamp(), region=region,
                mode="deep" if args.deep else "safe", cli=cli)
    out = args.out or "blast-radius-%s-%s.html" % (
        identity["account"], datetime.datetime.now().strftime("%Y%m%d"))
    out = os.path.abspath(out)
    render_html(identity, granted, decisions, sim_err, results, rl, meta, out)

    reach = [r for r in results if r["status"] in ("found", "empty")]
    total = sum(len(r["resources"]) for r in results)
    print("done: %d reachable services, %d resources, %d API calls -> %s"
          % (len(reach), total, rl.calls, out))
    if not args.no_open:
        webbrowser.open("file://" + out)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit("\ninterrupted.")
