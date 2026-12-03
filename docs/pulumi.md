# Pulumi programs, before deployment

`kxn pulumi://<project>` scans a Pulumi program's code before anything is
deployed, with the same AWS, Azure, Google Cloud and Kubernetes rules kxn runs
against live infrastructure. An S3 bucket without versioning, a security group
open to `0.0.0.0/0` on port 22, a public RDS instance or a privileged
Deployment is reported at review time, with the resource's URN, its logical
name and the line of the program that declares it.

```bash
kxn pulumi://./infra                         # runs `pulumi preview` for you
kxn pulumi://./infra --preview-file p.json   # reads a preview you already ran
kxn pulumi://./stack-export.json             # a deployed stack (`pulumi stack export`)
kxn pulumi://./infra?offline=true            # a Pulumi YAML program, no CLI at all
```

Every quick-scan option works: `-o json` (or `csv`, `html`, `minimal`...),
`--compliance`, `--framework nis2`, `-l 2`, `--save <backend>`,
`--alert <channel>`, `-R <rules>`. The exit code is 1 when a rule fails, 2
when nothing could be evaluated, 0 otherwise, so it drops into CI as is.

## How it works

Pulumi programs are TypeScript, Python, Go, C#, Java or YAML. kxn does not
parse those languages: it lets Pulumi run the program in **preview** mode and
reads the resource graph the program would create — each resource's type token
(`aws:s3/bucketV2:BucketV2`, `kubernetes:apps/v1:Deployment`), its inputs, and
which other resource each input comes from.

The preview kxn runs touches nothing real:

- **Nothing is deployed.** kxn runs `pulumi stack init` and `pulumi preview`,
  never `up`, `refresh` or `destroy`.
- **No real backend.** The stack is a throwaway one (`kxn-preview`) in a fresh
  local file backend in a temporary directory, encrypted with a random
  passphrase. A `backend:` setting in `Pulumi.yaml` is ignored. The project
  directory is not written to: the preview runs in a temporary directory that
  links to the project's files (on Unix).
- **No real credentials.** The preview gets a cleared environment (only the
  variables language toolchains need — not even the in-cluster Kubernetes
  service account variables), fake AWS keys, credential files that
  point nowhere, and provider settings that skip every account lookup:
  `aws:skipCredentialsValidation`, `aws:skipRequestingAccountId`,
  `aws:skipMetadataApiCheck`, `aws:skipRegionValidation`, a fake
  `gcp:accessToken`, a fake Azure identity, and
  `kubernetes:renderYamlToDirectory` so the Kubernetes provider renders
  manifests instead of talking to a cluster.

URI parameters:

| Parameter | Meaning |
|---|---|
| `stack=dev` | Copy the plain values of `Pulumi.dev.yaml` into the throwaway stack's config. Secret values, and settings that would point a provider at real credentials or a cluster (`aws:profile`, `kubernetes:context`...), are left out. |
| `region=eu-west-3` | `aws:region` of the default AWS provider (default: the stack's, else `us-east-1`). |
| `account_id=123456789012` | The AWS account the stack deploys to, for the cross-account trust check. |
| `preview=p.json` | Same as `--preview-file`. |
| `offline=true` | Read a Pulumi YAML program directly, without the CLI. |

`KXN_PULUMI_BIN` names the Pulumi CLI if it is not on the `PATH`;
`KXN_PULUMI_TIMEOUT` (seconds, default 1800) bounds the preview — the first one
downloads the provider plugins. `KXN_PULUMI_SAVE_PREVIEW=<file>` keeps the preview JSON
kxn produced, to scan it again with `--preview-file` or archive what was judged.

### In CI, without the Pulumi CLI in the kxn step

```bash
pulumi preview --json > preview.json        # in the job that has Pulumi and credentials
kxn pulumi://./infra --preview-file preview.json
```

A preview JSON from any stack works; `kxn` only reads it. With the project
directory as the target (as above), the findings of a YAML program also get
their line in `Pulumi.yaml`.

### What is known before deployment

A preview describes resources that do not exist yet. Each input is either
**set** by the program, **unset**, or **unknown** — it comes from a value only
known after deployment, such as another resource's ID or ARN.

- Unset inputs are read the way the cloud reads them, when it documents it:
  a KMS key without `enableKeyRotation` does not rotate, an S3 bucket without
  a versioning resource is not versioned, an RDS instance without
  `publiclyAccessible` is private. Each such value is listed under
  `_pulumi.defaults` in the finding, with the reason.
- When the cloud decides at creation from something outside the program —
  the account's EBS encryption by default, the AMI's and account's IMDS
  defaults, the subnet's public IP setting — the value is unknown.
- A rule whose verdict depends on an unknown value gets **no verdict**: it is
  listed under *Not evaluable before deployment* (`pulumi.not_evaluable_before_deployment`
  in JSON), not reported as a violation or a pass. The logic is three-valued,
  so a rule already decided by a known value is still judged: `name !=
  "default" OR ingress_rules_count == 0` passes for a group that is not a
  default group even if its rule count is unknown.

Settings that live on their own resource are followed through the
dependencies Pulumi records: a bucket's `BucketVersioning` and encryption
resources, a security group's `SecurityGroupRule`s, a role's
`RolePolicyAttachment`s and `RolePolicy`s, a Lambda function's `Permission`s,
a VPC's `FlowLog`, a storage account's blob and file service properties.

## Supported resources

| Pulumi type | kxn object | Rules that apply |
|---|---|---|
| `aws:s3:Bucket`, `aws:s3:BucketV2` (+ `BucketVersioning`, `BucketServerSideEncryptionConfiguration`, V2 variants) | `s3_bucket` | CIS 2.1.2 versioning, 2.1.5 encryption |
| `aws:s3:AccountPublicAccessBlock` | `s3_account_public_access_block` | CIS 2.1.1 (four settings) |
| `aws:ec2:SecurityGroup`, `aws:ec2:DefaultSecurityGroup` | `security_group`, `security_group_rule` (inline rules) | CIS 5.2 SSH, 5.3 RDP, 5.4 default group closed |
| `aws:ec2:SecurityGroupRule`, `aws:vpc:SecurityGroupIngressRule` / `EgressRule` | `security_group_rule` | CIS 5.2, 5.3 |
| `aws:rds:Instance` | `rds_instance` | CIS 2.3.1 encryption, 2.3.2 minor upgrades, 2.3.3 public access, 2.3.4 multi-AZ, 2.3.5 backups, 2.3.6 enhanced monitoring |
| `aws:rds:Cluster` | `rds_cluster` | encryption |
| `aws:ebs:Volume` | `ebs_volume` | CIS 2.2.1 encryption |
| `aws:ec2:Instance` | `instance` | CIS 2.8 IMDSv2, 5.6 no public IP |
| `aws:iam:Policy`, `RolePolicy`, `UserPolicy`, `GroupPolicy` | `aws_iam_policy` | CIS 1.17 `*:*`, wildcard action, wildcard resource, CIS 1.22 CloudShell |
| `aws:iam:Role` (+ `RolePolicyAttachment`, `RolePolicy`) | `iam_role`, `aws_iam_role` | CIS 1.16 admin attached, `*` principal, cross-account trust without ExternalId |
| `aws:iam:AccountPasswordPolicy` | `iam_account_password_policy`, `aws_iam_account_password_policy` | CIS 1.8–1.11 |
| `aws:kms:Key` | `kms_key` | CIS 3.8 rotation |
| `aws:cloudtrail:Trail` | `cloudtrail` | CIS 3.1 multi-region, 3.2 log validation, 3.4 CloudWatch, 3.7 bucket |
| `aws:lambda:Function` (+ `Permission`) | `lambda_function` | public invocation, deprecated runtime |
| `aws:sns:Topic`, `aws:sqs:Queue` | `sns_topic`, `sqs_queue` | KMS encryption |
| `aws:ecr:Repository` | `ecr_repository` | scan on push, KMS encryption |
| `aws:eks:Cluster` | `eks_cluster` | control-plane logs, public endpoint, secrets encryption |
| `aws:ec2:Vpc` (+ `FlowLog`) | `vpc` | CIS 3.9 flow logs |
| `aws:secretsmanager:Secret` (+ `SecretRotation`) | `secrets_manager` | rotation |
| `azure-native:storage:StorageAccount` (+ `BlobServiceProperties`, `FileServiceProperties`, `network:PrivateEndpoint`) | `storage_account` | CIS Azure 9.x: HTTPS only, TLS version, public blob access, shared keys, network default action, trusted services, soft delete, versioning, infrastructure encryption, geo-redundancy, private endpoints |
| `azure-native:network:NetworkSecurityGroup` (+ `SecurityRule`) | `nsg` | CIS Azure 7.1–7.4: RDP, SSH, UDP, HTTP(S) from the internet |
| `gcp:storage:Bucket` | `storage_bucket` | CIS GCP 5.2 uniform access, public access prevention, versioning |
| `gcp:compute:Firewall` | `compute_firewall` | CIS GCP 3.6 SSH, 3.7 RDP, 3.10 IAP-only admin access |
| `kubernetes:core/v1:Pod`, `apps/v1` `Deployment` / `StatefulSet` / `DaemonSet` / `ReplicaSet`, `batch/v1` `Job` / `CronJob` | `pods` (the pod template), `deployments` | CIS Kubernetes 5.2.x host namespaces, run as non-root, root user, 5.1.6 service account token, 5.7.x default namespace, resource limits |

The records have the shape the live providers produce (`aws://`, `azure://`,
`gcp://`, `k8s://`), so one rule judges the code and the deployed resource the
same way; the Azure and GCP records are built by the live providers' own
normalizers. Other resource types are listed as *not mapped* in the output.

## Limits

- **The Pulumi CLI and the program's language runtime are needed** to preview
  a TypeScript, Python, Go, .NET or Java program, with its dependencies
  installed (`npm install`, the Python virtualenv...). Without them, pass a
  preview JSON with `--preview-file`. A Pulumi YAML program can also be read
  without the CLI (`offline=true`, or automatically when no CLI is found), at
  the cost of provider defaults and auto-naming.
- **Post-deployment checks are skipped, not failed.** Anything only the live
  resource has — access key ages, an instance's restart count, a pod's phase,
  an account-level default — is *not evaluable before deployment*. Account-
  level settings that no program resource carries (EBS encryption by default,
  the account's S3 public access block when the program does not declare one)
  are only checked by `kxn aws://`.
- **Invokes run during the preview.** A program that calls a data source
  (`aws.ec2.getAmi`, `aws.getCallerIdentity`) makes that call with the fake
  credentials, which fails the preview. Run the preview yourself with real
  read-only credentials and pass it with `--preview-file`.
- **Explicit providers** (`new aws.Provider(...)`) do not take the default
  provider's settings: give them `skipCredentialsValidation: true` and
  `skipRequestingAccountId: true`, or pass a preview JSON.
- **A policy document built from other resources' outputs** (an ARN
  interpolated with `jsonStringify`) is unknown as a whole before deployment;
  its IAM rules are not evaluable.
- **Rules are reused as they are.** Two existing rules cannot see some cases on
  live resources either: `aws-cis-5.2` / `5.3` read `from_port` only, so a rule
  opening a port range that contains 22 (or all traffic, `-1`) is not caught;
  and `k8s-cis-5.2.1-no-privileged-containers` reads a `pods` property a pod
  does not have, so privileged containers are not reported (the container's
  `privileged` flag is in the record).
- Azure is covered for Azure Native (`azure-native:`), not the classic `azure:`
  provider. Storage-account settings whose default changed across ARM API
  versions (`allowBlobPublicAccess`, `minimumTlsVersion`,
  `allowCrossTenantReplication`) are unknown when the program leaves them
  unset.
- The Kubernetes namespace of a manifest without `metadata.namespace` is the
  provider's or the kubeconfig's, so the default-namespace rules are not
  evaluable for it.
- `pulumi://` is a quick-scan target: `kxn watch`, `kxn gather` and `kxn.toml`
  targets do not take it.

## Test fixtures

`tests/fixtures/pulumi/` holds five programs, each with compliant and
non-compliant resources and the expected findings in comments: AWS in YAML,
AWS in Python, Kubernetes in YAML and Google Cloud in YAML each come with the
`preview.json` that `kxn pulumi://` produced with the real Pulumi CLI
(`KXN_PULUMI_SAVE_PREVIEW`), so the test suite checks the mapping and the
findings without the CLI; the Azure Native program is checked through the
CLI-less YAML reader.
