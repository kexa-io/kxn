"""kxn test fixture: AWS resources, half compliant, half not.

Previewed by `kxn pulumi://` on a throwaway stack with fake credentials;
never deployed. The expected findings are in the comments.
"""

import json

import pulumi
import pulumi_aws as aws

# Compliant: versioned (encryption is AWS's SSE-S3 default).
assets = aws.s3.Bucket("assets", bucket="kxn-fixture-assets")
aws.s3.BucketVersioning(
    "assets-versioning",
    bucket=assets.id,
    versioning_configuration={"status": "Enabled"},
)

# FINDING aws-cis-2.1.2-s3-versioning: versioning suspended.
uploads = aws.s3.Bucket("uploads")
aws.s3.BucketVersioning(
    "uploads-versioning",
    bucket=uploads.id,
    versioning_configuration={"status": "Suspended"},
)

# FINDING aws-cis-5.2-no-open-ssh (inline rule).
admin_sg = aws.ec2.SecurityGroup(
    "admin-sg",
    description="admin access",
    ingress=[{"protocol": "tcp", "from_port": 22, "to_port": 22, "cidr_blocks": ["0.0.0.0/0"]}],
)

# Compliant: one CIDR, HTTPS only.
aws.vpc.SecurityGroupIngressRule(
    "admin-https",
    security_group_id=admin_sg.id,
    ip_protocol="tcp",
    from_port=443,
    to_port=443,
    cidr_ipv4="10.20.0.0/16",
)

# FINDING aws-cis-rds-cluster-encryption: Aurora storage left unencrypted.
aws.rds.Cluster(
    "orders",
    engine="aurora-postgresql",
    master_username="kxn",
    manage_master_user_password=True,
    skip_final_snapshot=True,
)

# Compliant.
aws.kms.Key("orders-key", enable_key_rotation=True)

# FINDINGS aws-iam-cis-1.17-no-admin-policy, aws-iam-no-wildcard-action,
# aws-iam-no-wildcard-resource.
aws.iam.Policy(
    "break-glass",
    policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
    }),
)

# Not evaluable before deployment: the document embeds the bucket's ARN,
# which does not exist yet.
aws.iam.Policy(
    "uploads-read",
    policy=pulumi.Output.json_dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": [uploads.arn.apply(lambda a: f"{a}/*")]}],
    }),
)

# Not evaluable before deployment: IMDSv2 and the public IP are left to the
# AMI, the account defaults and the subnet.
aws.ec2.Instance("worker", ami="ami-0123456789abcdef0", instance_type="t3.micro")

# FINDING aws-cis-3.1-cloudtrail-multi-region; log validation passes.
aws.cloudtrail.Trail(
    "audit",
    s3_bucket_name=assets.id,
    enable_log_file_validation=True,
    cloud_watch_logs_group_arn="arn:aws:logs:us-east-1:123456789012:log-group:audit:*",
)

pulumi.export("assets_bucket", assets.id)
