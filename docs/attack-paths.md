# Attack paths (AWS)

A compliance rule looks at one resource at a time: this security group is open
to the world, that role has `*:*`. Neither finding says what an attacker gets.
An **attack path** chains them: the internet reaches an EC2 instance through
the open security group, the instance runs with the admin role, so the internet
has administrator rights on the account.

`kxn paths` builds that chain from what it reads in an AWS account and reports
each path that ends in an outcome.

```bash
kxn paths aws://us-east-1                 # text, worst first
kxn paths aws://us-east-1 --output json   # the report described below
kxn paths aws://us-east-1 --dump-inventory account.json   # keep what was read
kxn paths --inventory account.json        # analyze it again, offline
```

The command exits 1 when a path is found (like a scan with violations) and 0
otherwise; `--no-fail` always exits 0. Credentials and the endpoint override
(`AWS_ENDPOINT_URL...`) are those of the AWS provider, see
[providers.md](providers.md#aws).

## Outcomes

| Outcome | Severity | Meaning |
|---------|----------|---------|
| `PUBLIC_EXPOSURE_TO_ADMIN` | critical | The internet reaches a workload (EC2 instance, Lambda function URL) or a role anyone can assume, and its credentials are administrator: directly, by assuming further roles, or through a privilege escalation primitive. |
| `PRIVILEGE_ESCALATION` | high | An IAM user or role that is not administrator can make itself administrator with a known IAM primitive. |
| `PUBLIC_DATA` | high | An S3 bucket is readable anonymously, or a bucket, secret or KMS key is readable by a workload the internet reaches. |

A path that relies on a policy condition (see [Limits](#limits)) is marked
`conditional` and is one severity lower (critical becomes high, high becomes
medium).

## The graph

| Node | Id |
|------|----|
| `internet` | `internet` |
| `iam_user`, `iam_role`, `iam_group` | ARN |
| `ec2_instance`, `lambda_function` | ARN |
| `s3_bucket`, `secret`, `kms_key` | ARN |
| `account_admin` | `aws:account:<id>:admin`, the administrator of the account |

| Edge | From → to | When |
|------|-----------|------|
| `exposed-to-internet` | internet → instance | the instance is running, has a public IPv4 address and a security group allowing `0.0.0.0/0` (or an IPv6 address and `::/0`), any port |
| `exposed-to-internet` | internet → function | the function has a URL with `AuthType` `NONE` |
| `exposed-to-internet` | internet → role | the trust policy allows `"Principal": "*"` with no condition |
| `has-instance-profile` | instance → role | the instance profile holds the role and the role trusts `ec2.amazonaws.com` |
| `execution-role` | function → role | the function's execution role |
| `can-assume` | principal → role | the trust policy names the principal (an explicit deny in its policies still wins), or trusts the account and the principal's policies allow `sts:AssumeRole` on the role |
| `admin-equivalent` | principal or group → admin | its policies allow every action on every resource |
| `escalation` | principal → admin, or → the admin principal or group it takes over | one of the primitives below |
| `can-read` | principal → data | `s3:GetObject` on `<bucket>/*`, `secretsmanager:GetSecretValue` on the secret, `kms:Decrypt` on the key |
| `anonymous-access` | internet → bucket | a bucket policy statement allows `s3:GetObject` or `s3:ListBucket` to `"*"` without a condition, or the ACL grants `READ`/`FULL_CONTROL` to `AllUsers` or `AuthenticatedUsers`, and Block Public Access (bucket or account) does not neutralise it |

Exposure paths start at each internet edge and walk the role edges breadth
first: the shortest way to administrator is reported (an admin role before an
escalation), once per exposed workload. When a workload does not reach
administrator, one `PUBLIC_DATA` path is reported per data resource its roles
can read. An exposed administrator is not also reported once per bucket.

### Administrator

A principal is administrator when its identity policies, capped by its
permissions boundary, allow every one of these on resource `*`: a made-up
action (only `"Action": "*"` or a `NotAction` that leaves everything else
matches it), `iam:CreateUser`, `iam:AttachRolePolicy`, `iam:PutUserPolicy`,
`iam:PassRole`, `sts:AssumeRole`, `ec2:RunInstances`, `s3:GetObject`,
`kms:Decrypt`, `secretsmanager:GetSecretValue`, `organizations:ListAccounts`.
`AdministratorAccess` is administrator; `PowerUserAccess` (everything except
IAM and Organizations) is not.

### Escalation primitives

For a principal that is not already administrator:

| Primitive | Condition |
|-----------|-----------|
| `iam:CreatePolicyVersion` | on a customer-managed policy attached to the principal or one of its groups |
| `iam:SetDefaultPolicyVersion` | on such a policy that has a non-default version granting administrator |
| `iam:AttachUserPolicy`, `iam:PutUserPolicy` | on the user itself |
| `iam:AttachGroupPolicy`, `iam:PutGroupPolicy` | on a group of the user |
| `iam:AttachRolePolicy`, `iam:PutRolePolicy` | on the role itself |
| `iam:AddUserToGroup` | on an administrator group the user is not in |
| `iam:PassRole` + `ec2:RunInstances` | on an administrator role that trusts EC2 and is in an instance profile |
| `iam:PassRole` + `lambda:CreateFunction` + `lambda:InvokeFunction` (or `lambda:CreateEventSourceMapping`) | administrator role trusting Lambda |
| `iam:PassRole` + `cloudformation:CreateStack` | administrator role trusting CloudFormation |
| `iam:PassRole` + `glue:CreateDevEndpoint`, or `glue:CreateJob` + `glue:StartJobRun` | administrator role trusting Glue |
| `iam:PassRole` + `datapipeline:CreatePipeline` + `PutPipelineDefinition` + `ActivatePipeline` | administrator role trusting Data Pipeline |
| `iam:CreateAccessKey`, `iam:CreateLoginProfile`, `iam:UpdateLoginProfile` | on another administrator user |
| `iam:UpdateAssumeRolePolicy` | on an administrator role |

The self-modification primitives (the first seven rows) only count when the
principal's permissions boundary allows administrator, or when the principal
can also remove its boundary (`iam:DeleteUserPermissionsBoundary` /
`iam:DeleteRolePermissionsBoundary`, which is then part of the primitive).
Taking over another principal is not limited by the attacker's own boundary.
AWS-managed policies cannot be edited and are skipped.

Plain `sts:AssumeRole` into an administrator role is not reported as an
escalation from users: it is how delegated administration is set up. It is
followed in exposure paths, where the caller is a workload the internet
reaches.

## Policy evaluation

`Action`/`NotAction` and `Resource`/`NotResource` with `*` and `?` wildcards
(actions case-insensitive, resources case-sensitive), explicit `Deny` over
`Allow`, permissions boundaries, and `${aws:username}` in resources. Any other
policy variable makes its pattern match nothing.

## Limits

Each report carries this list in `limits`.

- **Conditions are not evaluated.** An `Allow` with a `Condition` is assumed to
  apply and a `Deny` with a `Condition` is assumed not to; the step and its
  path are marked `conditional`. Exception: a public trust policy or public
  bucket statement with a condition (`aws:PrincipalOrgID`, `aws:SourceVpce`) is
  not treated as public.
- Service control policies, resource control policies and session policies are
  not read: a path an SCP blocks is still reported.
- Resource-based policies other than trust policies, bucket policies and ACLs
  are not read: a KMS key policy or a secret policy that denies the role is not
  seen, and one that grants a principal directly is not either.
- Network exposure ignores network ACLs, route tables (a public IP in a subnet
  without an internet gateway), load balancers and API Gateway.
- Cross-account trust is not followed: only principals of the scanned account
  are nodes.
- EC2, Lambda, secrets and KMS keys are read in the scanned region; IAM is
  global and S3 buckets are read in their own regions.
- `gaps` lists what could not be read while building the graph (an attached
  policy that was not returned, a group or security group missing). A path
  through them may be missing.

## What is read

All through the AWS APIs, with the provider's credentials:
`iam:GetAccountAuthorizationDetails`, `sts:GetCallerIdentity`,
`ec2:DescribeInstances`, `ec2:DescribeSecurityGroups`,
`lambda:ListFunctions`, `lambda:GetFunctionUrlConfig`, `s3:ListAllMyBuckets`,
`s3:GetBucketLocation`, `s3:GetBucketPolicy`, `s3:GetBucketAcl`,
`s3:GetBucketPublicAccessBlock`, `s3:GetAccountPublicAccessBlock`,
`secretsmanager:ListSecrets`, `kms:ListKeys` (all read-only). A failed call fails the run rather than reporting "no path"
for what could not be read; only the documented "not configured" answers (no
bucket policy, no Block Public Access configuration, no function URL) are
read as such.

## JSON report

`--output json` prints one object; `schema_version` changes only when a field
is removed or changes meaning.

```json
{
  "schema_version": 1,
  "provider": "aws",
  "account_id": "400000000004",
  "region": "us-east-1",
  "summary": {
    "paths": 5,
    "by_outcome": { "PRIVILEGE_ESCALATION": 2, "PUBLIC_DATA": 2, "PUBLIC_EXPOSURE_TO_ADMIN": 1 },
    "by_severity": { "critical": 1, "high": 4, "medium": 0 }
  },
  "paths": [
    {
      "id": "ap-7d26ba874369a711",
      "outcome": "PUBLIC_EXPOSURE_TO_ADMIN",
      "severity": "critical",
      "level": 3,
      "title": "Internet-exposed EC2 instance i-a75321f877f69e095 (exposed-admin) leads to administrator access",
      "source": { "id": "internet", "kind": "internet", "name": "internet" },
      "target": { "id": "aws:account:400000000004:admin", "kind": "account_admin", "name": "administrator of account 400000000004" },
      "steps": [
        { "from": "internet", "to": "arn:aws:ec2:us-east-1:400000000004:instance/i-a75321f877f69e095",
          "kind": "exposed-to-internet", "detail": "public IP 54.214.69.141; sg-dd487d3e3ea025dda allows tcp/22 from 0.0.0.0/0", "conditional": false },
        { "from": "arn:aws:ec2:us-east-1:400000000004:instance/i-a75321f877f69e095", "to": "arn:aws:iam::400000000004:role/admin-ec2",
          "kind": "has-instance-profile", "detail": "instance profile admin-ec2-profile", "conditional": false },
        { "from": "arn:aws:iam::400000000004:role/admin-ec2", "to": "aws:account:400000000004:admin",
          "kind": "admin-equivalent", "detail": "its policies allow every action on every resource", "conditional": false }
      ],
      "conditional": false,
      "remediation": "Break the chain at its cheapest link: ..."
    }
  ],
  "nodes": [ { "id": "...", "kind": "iam_role", "name": "admin-ec2" } ],
  "edges": [ { "from": "...", "to": "...", "kind": "can-assume", "detail": "...", "conditional": false } ],
  "limits": [ "..." ],
  "gaps": []
}
```

- `id` is a hash of the outcome and the nodes (and primitives) the path goes
  through: the same path keeps its id from one run to the next, and adding an
  unrelated resource does not change it.
- An `escalation` step also has `primitive` (`"iam:PassRole + ec2:RunInstances"`).
- `nodes` and `edges` are the whole graph, not only the nodes on a path.

## As rule results: `--save` and `--alert`

The AWS provider serves the same paths as the object `attack_path`, one
resource per path, and `rules/aws-attack-paths.toml` has one rule per outcome
(`apply_to = "outcome=..."`, failing on every path). A quick scan with that
pack saves and alerts on paths like on any finding:

```bash
kxn aws://us-east-1 --rules rules/aws-attack-paths.toml \
  --save postgresql://... --alert slack://...
```

An `attack_path` resource has `id`, `name` (`internet -> i-0abc -> admin-ec2 ->
administrator of account ...`, what a violation shows), `outcome`, `severity`,
`level`, `title`, `source`, `source_kind`, `target`, `target_kind`,
`step_count`, `steps` (one line per step), `primitives`, `conditional`,
`remediation`, `account_id` and `path_found` (always `true`).

## Live test

The analysis was run against [Moto](https://github.com/getmoto/moto) (an
open-source AWS emulator) with this account:

| Resource | Setup | Expected |
|----------|-------|----------|
| role `admin-ec2` | trusts EC2, `*:*`, in instance profile `admin-ec2-profile` | |
| instance `exposed-admin` | public IP, security group with tcp/22 from `0.0.0.0/0`, profile `admin-ec2-profile` | `PUBLIC_EXPOSURE_TO_ADMIN` |
| user `deployer` | `iam:PassRole` + `ec2:RunInstances` on `*` | `PRIVILEGE_ESCALATION` |
| user `policy-editor` | `iam:CreatePolicyVersion` on `editor-policy`, which is attached to it | `PRIVILEGE_ESCALATION` |
| bucket `paths-public` | bucket policy: `s3:GetObject` to `"*"` | `PUBLIC_DATA` |
| function `public-fn` | URL with `AuthType NONE`, role reads secret `db-password` | `PUBLIC_DATA` |
| instance `private-admin` | admin profile, security group open to `10.0.0.0/8` only | none |
| instance `exposed-readonly` | open security group, role that can only list buckets | none |
| user `safe-deployer` | `iam:PassRole` on the read-only role only, `ec2:RunInstances` | none |
| user `denied-deployer` | `iam:PassRole` on `*` but an explicit `Deny` on `admin-ec2` | none |
| user `safe-editor` | `iam:CreatePolicyVersion` on a policy attached to nobody | none |
| user `reader` | `iam:Get*`, `iam:List*`, `ec2:Describe*`, `s3:List*` | none |
| bucket `paths-blocked` | public policy, Block Public Access `RestrictPublicBuckets` on | none |
| bucket `paths-private` | no policy | none |
| function `iam-fn` | URL with `AuthType AWS_IAM`, same role | none |

`kxn paths` reported exactly the five expected paths, and the
`aws-attack-paths` pack failed five times (one rule per outcome). Closing
port 22 on the open security group and removing `deployer`'s policy removed
exactly those two paths on the next run; the three others kept their ids, and
`--save file://...` stored the three remaining violations.
