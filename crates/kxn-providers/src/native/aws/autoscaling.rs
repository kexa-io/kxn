//! EC2 Auto Scaling groups and launch configurations (Query API 2011-01-01).
//!
//! API reference: <https://docs.aws.amazon.com/autoscaling/ec2/APIReference/>.

use super::prelude::*;
use super::scan_helpers::user_data_holds_secret;

const AUTOSCALING: Service = Service {
    env_id: "AUTO_SCALING",
    signing_name: "autoscaling",
    host: Host::Regional("autoscaling"),
};
const VERSION: &str = "2011-01-01";

pub(super) const OBJECTS: &[AwsObject] = &[
    AwsObject::native("aws_autoscaling_group", |p, _| {
        Box::pin(p.gather_autoscaling_groups())
    }),
    AwsObject::native("aws_autoscaling_launch_configuration", |p, _| {
        Box::pin(p.gather_launch_configurations())
    }),
];

fn s<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(|x| x.as_str()).unwrap_or_default()
}

fn normalize_group(g: &Value) -> Value {
    let launch_template = g.get("LaunchTemplate").is_some()
        || g.pointer("/MixedInstancesPolicy/LaunchTemplate").is_some();
    let load_balancers =
        members(g.get("LoadBalancerNames")).len() + members(g.get("TargetGroupARNs")).len();
    let instance_types: Vec<&str> =
        members(g.pointer("/MixedInstancesPolicy/LaunchTemplate/Overrides"))
            .into_iter()
            .map(|o| s(o, "InstanceType"))
            .filter(|t| !t.is_empty())
            .collect();
    json!({
        "name": s(g, "AutoScalingGroupName"),
        "az_count": members(g.get("AvailabilityZones")).len(),
        "health_check_type": s(g, "HealthCheckType"),
        "load_balancer_count": load_balancers,
        "uses_launch_template": launch_template,
        "launch_configuration_name": s(g, "LaunchConfigurationName"),
        "mixed_instance_types": instance_types.len(),
    })
}

fn normalize_launch_configuration(lc: &Value) -> Value {
    // No `MetadataOptions`: the instances launch with the account default,
    // `optional` unless it was changed — not "required" by this configuration.
    let tokens = lc
        .pointer("/MetadataOptions/HttpTokens")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    json!({
        "name": s(lc, "LaunchConfigurationName"),
        "http_tokens": tokens,
        "imdsv2_required": tokens == "required"
            || lc.pointer("/MetadataOptions/HttpEndpoint").and_then(|v| v.as_str()) == Some("disabled"),
        // Absent: the subnet's setting applies, nothing is forced here.
        "associate_public_ip_address": lc.get("AssociatePublicIpAddress").and_then(as_bool).unwrap_or(false),
        "user_data_has_secrets": user_data_holds_secret(s(lc, "UserData")),
    })
}

impl AwsProvider {
    /// Every member of an Auto Scaling `Describe*` list, following `NextToken`.
    async fn autoscaling_list(
        &self,
        action: &str,
        list: &str,
    ) -> Result<Vec<Value>, ProviderError> {
        let mut out = Vec::new();
        let mut token: Option<String> = None;
        let result_key = format!("{action}Result");
        loop {
            let mut params: Vec<(&str, String)> = vec![("MaxRecords", "100".into())];
            if let Some(t) = &token {
                params.push(("NextToken", t.clone()));
            }
            let doc = self
                .query_call(&AUTOSCALING, VERSION, action, &params)
                .await?;
            let result = doc.get(&result_key).cloned().unwrap_or(Value::Null);
            out.extend(members(result.get(list)).into_iter().cloned());
            token = result
                .get("NextToken")
                .and_then(|v| v.as_str())
                .filter(|t| !t.is_empty())
                .map(String::from);
            if token.is_none() {
                return Ok(out);
            }
        }
    }

    async fn gather_autoscaling_groups(&self) -> Result<Vec<Value>, ProviderError> {
        let groups = self
            .autoscaling_list("DescribeAutoScalingGroups", "AutoScalingGroups")
            .await?;
        Ok(groups.iter().map(normalize_group).collect())
    }

    async fn gather_launch_configurations(&self) -> Result<Vec<Value>, ProviderError> {
        let configs = self
            .autoscaling_list("DescribeLaunchConfigurations", "LaunchConfigurations")
            .await?;
        Ok(configs.iter().map(normalize_launch_configuration).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `DescribeAutoScalingGroups` and `DescribeLaunchConfigurations` examples
    /// of <https://docs.aws.amazon.com/autoscaling/ec2/APIReference/>.
    #[test]
    fn normalizes_groups_and_launch_configurations() {
        let doc = parse_xml(
            r#"<DescribeAutoScalingGroupsResponse xmlns="https://autoscaling.amazonaws.com/doc/2011-01-01/">
<DescribeAutoScalingGroupsResult>
    <AutoScalingGroups>
        <member>
          <HealthCheckType>ELB</HealthCheckType>
          <LoadBalancerNames><member>my-lb</member></LoadBalancerNames>
          <AvailabilityZones><member>us-east-1b</member><member>us-east-1a</member></AvailabilityZones>
          <AutoScalingGroupName>my-asg</AutoScalingGroupName>
          <LaunchConfigurationName>my-lc</LaunchConfigurationName>
          <TargetGroupARNs/>
        </member>
        <member>
          <HealthCheckType>EC2</HealthCheckType>
          <LoadBalancerNames/>
          <AvailabilityZones><member>us-east-1a</member></AvailabilityZones>
          <AutoScalingGroupName>my-asg-lt</AutoScalingGroupName>
          <LaunchTemplate><LaunchTemplateId>lt-0123</LaunchTemplateId><Version>$Default</Version></LaunchTemplate>
        </member>
    </AutoScalingGroups>
</DescribeAutoScalingGroupsResult>
</DescribeAutoScalingGroupsResponse>"#,
        )
        .unwrap();
        let groups: Vec<Value> =
            members(doc.pointer("/DescribeAutoScalingGroupsResult/AutoScalingGroups"))
                .into_iter()
                .map(normalize_group)
                .collect();
        assert_eq!(groups[0]["az_count"], json!(2));
        assert_eq!(groups[0]["load_balancer_count"], json!(1));
        assert_eq!(groups[0]["uses_launch_template"], json!(false));
        assert_eq!(groups[1]["uses_launch_template"], json!(true));
        assert_eq!(groups[1]["health_check_type"], json!("EC2"));

        let lc = normalize_launch_configuration(&json!({
            "LaunchConfigurationName": "my-lc",
            "AssociatePublicIpAddress": "true",
            "MetadataOptions": { "HttpTokens": "optional", "HttpEndpoint": "enabled" },
            "UserData": ""
        }));
        assert_eq!(lc["imdsv2_required"], json!(false));
        assert_eq!(lc["associate_public_ip_address"], json!(true));
        assert_eq!(lc["user_data_has_secrets"], json!(false));
    }
}
