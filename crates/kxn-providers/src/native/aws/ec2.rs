//! EC2: EBS volumes and security groups through Cloud Control, and VPCs joined
//! to their flow logs.

use super::prelude::*;

pub(super) const OBJECTS: &[AwsObject] = &[
    AwsObject::cloud_control("ebs_volume", "AWS::EC2::Volume", normalize_ebs_volume),
    AwsObject::cloud_control(
        "security_group",
        "AWS::EC2::SecurityGroup",
        normalize_security_group,
    ),
    AwsObject::native("vpc", |p, _| Box::pin(p.gather_vpcs())),
];

fn normalize_ebs_volume(p: &Value) -> Option<Value> {
    Some(json!({
        "id": p.get("VolumeId").cloned().unwrap_or(Value::Null),
        "encrypted": as_bool(p.get("Encrypted")?)?,
    }))
}

fn normalize_security_group(p: &Value) -> Option<Value> {
    Some(json!({
        "id": p.get("GroupId").cloned().unwrap_or(Value::Null),
        "name": p.get("GroupName").and_then(|v| v.as_str())?,
        // CloudFormation omits an empty list rather than sending `[]`, so no
        // `SecurityGroupIngress` means no ingress rule — which is the compliant
        // state CIS 5.4 is looking for on the default group.
        "ingress_rules_count": p
            .get("SecurityGroupIngress")
            .and_then(|v| v.as_array())
            .map(|r| r.len())
            .unwrap_or(0),
    }))
}

/// `enable_flow_logs` per VPC: a VPC has flow logs when some `AWS::EC2::FlowLog`
/// names it in `ResourceId`. The caller must have both listings in hand — a
/// missing flow-log listing would make every VPC look unmonitored.
fn join_vpc_flow_logs(vpcs: &[Value], flow_logs: &[Value]) -> Vec<Value> {
    let monitored: std::collections::HashSet<&str> = flow_logs
        .iter()
        .filter_map(|f| f.pointer("/Properties/ResourceId").and_then(|v| v.as_str()))
        .collect();

    vpcs.iter()
        .filter_map(|v| {
            let props = v.get("Properties")?;
            let vpc_id = props
                .get("VpcId")
                .and_then(|x| x.as_str())
                .or_else(|| v.get("Identifier").and_then(|x| x.as_str()))?;
            Some(json!({
                "id": vpc_id,
                "cidr_block": props.get("CidrBlock").cloned().unwrap_or(Value::Null),
                "enable_flow_logs": monitored.contains(vpc_id),
            }))
        })
        .collect()
}

impl AwsProvider {
    async fn gather_vpcs(&self) -> Result<Vec<Value>, ProviderError> {
        // The join is the whole point: `AWS::EC2::VPC` has no flow-log field,
        // so "flow logs on?" is answered by whether any AWS::EC2::FlowLog names
        // this VPC. If the flow-log listing fails we must fail too — answering
        // `false` for every VPC would invent a finding on the entire estate.
        let flow_logs = self.cloud_control_resources("AWS::EC2::FlowLog").await?;
        let vpcs = self.cloud_control_resources("AWS::EC2::VPC").await?;
        Ok(join_vpc_flow_logs(&vpcs, &flow_logs))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_a_security_group_and_counts_its_ingress() {
        let sg = normalize(
            "security_group",
            &json!({
                "GroupId": "sg-0abc",
                "GroupName": "default",
                "GroupDescription": "default VPC security group",
                "VpcId": "vpc-0123",
                "SecurityGroupIngress": [
                    { "IpProtocol": "-1", "SourceSecurityGroupId": "sg-0abc" }
                ]
            }),
        )
        .unwrap();
        assert_eq!(sg["name"], json!("default"));
        assert_eq!(sg["ingress_rules_count"], json!(1));

        // CloudFormation omits the list when it is empty; that is zero rules,
        // which is the compliant state CIS 5.4 looks for.
        let empty = normalize(
            "security_group",
            &json!({ "GroupId": "sg-1", "GroupName": "default" }),
        )
        .unwrap();
        assert_eq!(empty["ingress_rules_count"], json!(0));
    }

    /// CIS 3.9 is answered by a join, because `AWS::EC2::VPC` carries no
    /// flow-log field of its own.
    #[test]
    fn joins_vpcs_to_their_flow_logs() {
        let vpcs = vec![
            json!({ "Identifier": "vpc-monitored",
                    "Properties": { "VpcId": "vpc-monitored", "CidrBlock": "10.0.0.0/16" } }),
            json!({ "Identifier": "vpc-dark",
                    "Properties": { "VpcId": "vpc-dark", "CidrBlock": "10.1.0.0/16" } }),
        ];
        let flow_logs = vec![json!({
            "Identifier": "fl-1",
            "Properties": { "Id": "fl-1", "ResourceId": "vpc-monitored",
                            "ResourceType": "VPC", "TrafficType": "ALL" }
        })];

        let joined = join_vpc_flow_logs(&vpcs, &flow_logs);
        assert_eq!(joined.len(), 2);
        assert_eq!(joined[0]["enable_flow_logs"], json!(true));
        assert_eq!(joined[1]["enable_flow_logs"], json!(false));
        assert_eq!(joined[1]["id"], json!("vpc-dark"));
    }
}
