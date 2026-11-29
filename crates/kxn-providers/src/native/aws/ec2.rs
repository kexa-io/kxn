//! EC2 compute and storage, through the EC2 Query API: instances, EBS volumes
//! and snapshots, AMIs, launch templates, Elastic IPs and the account's EBS
//! default encryption. The network side of the same API (VPCs, security
//! groups, NACLs…) lives in `vpc.rs`.
//!
//! API reference: <https://docs.aws.amazon.com/AWSEC2/latest/APIReference/>.

use std::collections::HashSet;

use super::prelude::*;
use super::scan_helpers::user_data_holds_secret;

pub(super) const EC2: Service = Service {
    env_id: "EC2",
    signing_name: "ec2",
    host: Host::Regional("ec2"),
};
pub(super) const EC2_VERSION: &str = "2016-11-15";

pub(super) const OBJECTS: &[AwsObject] = &[
    AwsObject::native("instance", |p, _| Box::pin(p.gather_instances())),
    AwsObject::native("aws_ec2_stopped_instance", |p, _| {
        Box::pin(p.gather_stopped_instances())
    }),
    AwsObject::native("ebs_volume", |p, _| Box::pin(p.gather_volumes())),
    AwsObject::native("ebs_encryption_by_default", |p, _| {
        Box::pin(p.gather_ebs_encryption_by_default())
    }),
    AwsObject::native("aws_ec2_snapshot", |p, _| Box::pin(p.gather_snapshots())),
    AwsObject::native("aws_ec2_image", |p, _| Box::pin(p.gather_images())),
    AwsObject::native("aws_ec2_launch_template", |p, _| {
        Box::pin(p.gather_launch_templates())
    }),
    AwsObject::native("aws_ec2_elastic_ip", |p, _| {
        Box::pin(p.gather_elastic_ips())
    }),
];

// ───────────────────────────── helpers ─────────────────────────────

pub(super) fn text<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(|x| x.as_str()).unwrap_or_default()
}

/// The `Name` tag of an EC2 resource (`tagSet`), or `""`.
pub(super) fn name_tag(v: &Value) -> String {
    repeated(v.get("tagSet"), "item")
        .into_iter()
        .find(|t| text(t, "key") == "Name")
        .map(|t| text(t, "value").to_string())
        .unwrap_or_default()
}

/// The `Name` tag, or the id when the resource has none: what a report shows
/// to tell resources apart.
pub(super) fn name_or(v: &Value, id: &str) -> String {
    let name = name_tag(v);
    if name.is_empty() {
        id.to_string()
    } else {
        name
    }
}

/// `<x><value>…</value></x>`, the shape of `DescribeInstanceAttribute` answers.
fn attribute_value<'a>(doc: &'a Value, attribute: &str) -> Option<&'a str> {
    doc.get(attribute)
        .and_then(|a| a.get("value"))
        .and_then(|v| v.as_str())
}

// ───────────────────────────── normalizers ─────────────────────────────

/// One `DescribeInstances` item, plus the two attributes only
/// `DescribeInstanceAttribute` answers.
fn normalize_instance(
    item: &Value,
    termination_protection: bool,
    user_data_has_secrets: bool,
) -> Option<Value> {
    // EC2 has returned `metadataOptions` for every instance since IMDSv2
    // shipped. Without it the IMDS rules would read "" and report IMDSv1, so a
    // body without it is dropped instead.
    let md = item.get("metadataOptions")?;
    let http_tokens = text(md, "httpTokens");
    if http_tokens.is_empty() {
        return None;
    }
    let public_ip = text(item, "ipAddress");
    let network_interfaces = repeated(item.get("networkInterfaceSet"), "item").len();
    let security_groups: Vec<&str> = repeated(item.get("groupSet"), "item")
        .into_iter()
        .map(|g| text(g, "groupId"))
        .collect();
    let profile = item
        .pointer("/iamInstanceProfile/arn")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    Some(json!({
        "id": text(item, "instanceId"),
        "name": name_or(item, text(item, "instanceId")),
        "state": item.pointer("/instanceState/name").and_then(|v| v.as_str()).unwrap_or_default(),
        "instance_type": text(item, "instanceType"),
        "image_id": text(item, "imageId"),
        "vpc_id": text(item, "vpcId"),
        "subnet_id": text(item, "subnetId"),
        "launch_time": text(item, "launchTime"),
        // The list-of-one shape `aws-cis` addresses (`metadata_options.0.http_tokens`).
        "metadata_options": [{
            "http_tokens": http_tokens,
            "http_endpoint": text(md, "httpEndpoint"),
            "http_put_response_hop_limit": md.get("httpPutResponseHopLimit").and_then(as_u64),
        }],
        "imdsv2_required": http_tokens == "required" || text(md, "httpEndpoint") == "disabled",
        "public_ip": public_ip,
        "associate_public_ip_address": !public_ip.is_empty(),
        // `monitoring.state` is `disabled` (basic, 5 min) or `enabled`
        // (detailed, 1 min); `pending` while it is being switched on.
        "detailed_monitoring": item.pointer("/monitoring/state").and_then(|v| v.as_str()) == Some("enabled"),
        "iam_instance_profile": profile,
        "has_instance_profile": !profile.is_empty(),
        "virtualization_type": text(item, "virtualizationType"),
        "network_interface_count": network_interfaces,
        "security_groups": security_groups,
        "termination_protection": termination_protection,
        "user_data_has_secrets": user_data_has_secrets,
    }))
}

/// `User initiated (2024-01-15 09:30:00 GMT)` — the documented
/// `stateTransitionReason` of a stopped instance — to the stop date. Some
/// implementations write `UTC` for `GMT`; both name the same zone.
fn stopped_since(reason: &str) -> Option<DateTime<Utc>> {
    let open = reason.rfind('(')?;
    let inner = reason[open + 1..].trim_end_matches(')').trim();
    let stamp = inner
        .strip_suffix("GMT")
        .or_else(|| inner.strip_suffix("UTC"))?
        .trim();
    chrono::NaiveDateTime::parse_from_str(stamp, "%Y-%m-%d %H:%M:%S")
        .ok()
        .map(|n| n.and_utc())
}

fn normalize_stopped_instance(item: &Value, now: DateTime<Utc>) -> Option<Value> {
    if item.pointer("/instanceState/name").and_then(|v| v.as_str()) != Some("stopped") {
        return None;
    }
    let reason = text(item, "reason");
    let Some(since) = stopped_since(reason) else {
        tracing::warn!(
            instance = text(item, "instanceId"),
            reason,
            "AWS: stopped instance without a stop date in stateTransitionReason; not scored"
        );
        return None;
    };
    Some(json!({
        "id": text(item, "instanceId"),
        "name": name_or(item, text(item, "instanceId")),
        "stopped_since": since.to_rfc3339(),
        "stopped_days": days_between(since, now),
    }))
}

fn normalize_volume(item: &Value, snapshotted: &HashSet<String>) -> Option<Value> {
    let id = text(item, "volumeId");
    let encrypted = as_bool(item.get("encrypted")?)?;
    let attachments = repeated(item.get("attachmentSet"), "item").len();
    Some(json!({
        "id": id,
        "name": name_or(item, id),
        "encrypted": encrypted,
        "kms_key_id": text(item, "kmsKeyId"),
        "state": text(item, "status"),
        "attached": attachments > 0,
        "size_gib": item.get("size").and_then(as_u64),
        "volume_type": text(item, "volumeType"),
        "has_snapshot": snapshotted.contains(id),
    }))
}

/// One snapshot and its `createVolumePermission` list.
fn normalize_snapshot(item: &Value, permissions: &Value) -> Option<Value> {
    let encrypted = as_bool(item.get("encrypted")?)?;
    let grants = repeated(permissions.get("createVolumePermission"), "item");
    let public = grants.iter().any(|g| text(g, "group") == "all");
    let shared_with: Vec<&str> = grants
        .iter()
        .map(|g| text(g, "userId"))
        .filter(|u| !u.is_empty())
        .collect();
    Some(json!({
        "id": text(item, "snapshotId"),
        "volume_id": text(item, "volumeId"),
        "encrypted": encrypted,
        "public": public,
        "shared_with_accounts": shared_with,
        "start_time": text(item, "startTime"),
    }))
}

fn normalize_image(item: &Value) -> Option<Value> {
    let public = as_bool(item.get("isPublic")?)?;
    let ebs: Vec<&Value> = repeated(item.get("blockDeviceMapping"), "item")
        .into_iter()
        .filter_map(|m| m.get("ebs"))
        .collect();
    let unencrypted = ebs
        .iter()
        .filter(|e| e.get("encrypted").and_then(as_bool) != Some(true))
        .count();
    Some(json!({
        "id": text(item, "imageId"),
        "name": text(item, "name"),
        "public": public,
        "creation_date": text(item, "creationDate"),
        "ebs_snapshot_count": ebs.len(),
        "unencrypted_ebs_snapshot_count": unencrypted,
    }))
}

/// One launch template and the data of its default version.
fn normalize_launch_template(template: &Value, data: &Value) -> Value {
    // An absent `MetadataOptions` launches with the account / AMI default,
    // which is `optional` unless the account-level IMDS default was changed:
    // not "required" by this template, which is what the rule asks.
    let http_tokens = data
        .pointer("/metadataOptions/httpTokens")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    let public_ip = repeated(data.get("networkInterfaceSet"), "item")
        .into_iter()
        .any(|ni| ni.get("associatePublicIpAddress").and_then(as_bool) == Some(true));
    json!({
        "id": text(template, "launchTemplateId"),
        "name": text(template, "launchTemplateName"),
        "default_version": text(template, "defaultVersionNumber"),
        "http_tokens": http_tokens,
        "imdsv2_required": http_tokens == "required"
            || data.pointer("/metadataOptions/httpEndpoint").and_then(|v| v.as_str()) == Some("disabled"),
        "associate_public_ip_address": public_ip,
        "user_data_has_secrets": user_data_holds_secret(text(data, "userData")),
    })
}

fn normalize_elastic_ip(item: &Value) -> Value {
    json!({
        "public_ip": text(item, "publicIp"),
        "allocation_id": text(item, "allocationId"),
        "associated": !text(item, "associationId").is_empty()
            || !text(item, "instanceId").is_empty()
            || !text(item, "networkInterfaceId").is_empty(),
    })
}

// ───────────────────────────── gatherers ─────────────────────────────

impl AwsProvider {
    /// Every item of an EC2 `Describe*` call, following `nextToken`.
    pub(super) async fn ec2_describe(
        &self,
        action: &str,
        set: &str,
        params: &[(&str, String)],
    ) -> Result<Vec<Value>, ProviderError> {
        let mut out = Vec::new();
        let mut token: Option<String> = None;
        loop {
            let mut page: Vec<(&str, String)> = params.to_vec();
            if let Some(t) = &token {
                page.push(("NextToken", t.clone()));
            }
            let doc = self.query_call(&EC2, EC2_VERSION, action, &page).await?;
            out.extend(repeated(doc.get(set), "item").into_iter().cloned());
            token = doc
                .get("nextToken")
                .and_then(|v| v.as_str())
                .filter(|t| !t.is_empty())
                .map(String::from);
            if token.is_none() {
                return Ok(out);
            }
        }
    }

    /// Every instance of the region but the terminated ones, shared by
    /// `instance` and `aws_ec2_stopped_instance`.
    async fn ec2_instances(&self) -> Result<Arc<Vec<Value>>, ProviderError> {
        self.memoized("ec2.instances", || async {
            let reservations = self
                .ec2_describe(
                    "DescribeInstances",
                    "reservationSet",
                    &[("MaxResults", "1000".into())],
                )
                .await?;
            Ok(reservations
                .iter()
                .flat_map(|r| repeated(r.get("instancesSet"), "item"))
                .filter(|i| {
                    !matches!(
                        i.pointer("/instanceState/name").and_then(|v| v.as_str()),
                        Some("terminated") | Some("shutting-down")
                    )
                })
                .cloned()
                .collect::<Vec<Value>>())
        })
        .await
    }

    async fn instance_attribute(
        &self,
        instance_id: &str,
        attribute: &str,
    ) -> Result<Value, ProviderError> {
        self.query_call(
            &EC2,
            EC2_VERSION,
            "DescribeInstanceAttribute",
            &[
                ("InstanceId", instance_id.to_string()),
                ("Attribute", attribute.to_string()),
            ],
        )
        .await
    }

    async fn gather_instances(&self) -> Result<Vec<Value>, ProviderError> {
        let instances = self.ec2_instances().await?;
        let rows = self
            .fan_out(
                instances.iter().cloned().collect(),
                |item: Value| async move {
                    let item = &item;
                    let id = text(item, "instanceId");
                    let termination = self.instance_attribute(id, "disableApiTermination").await?;
                    let termination = attribute_value(&termination, "disableApiTermination")
                        .and_then(|v| as_bool(&Value::String(v.to_string())));
                    let user_data = self.instance_attribute(id, "userData").await?;
                    // No user data answers `<userData/>`: nothing to leak.
                    let secrets = attribute_value(&user_data, "userData")
                        .map(user_data_holds_secret)
                        .unwrap_or(false);
                    Ok::<_, ProviderError>(
                        termination.and_then(|t| normalize_instance(item, t, secrets)),
                    )
                },
            )
            .await?;
        Ok(rows.into_iter().flatten().collect())
    }

    async fn gather_stopped_instances(&self) -> Result<Vec<Value>, ProviderError> {
        let now = Utc::now();
        Ok(self
            .ec2_instances()
            .await?
            .iter()
            .filter_map(|i| normalize_stopped_instance(i, now))
            .collect())
    }

    /// Snapshots this account owns, shared by `ebs_volume` (has a snapshot?)
    /// and `aws_ec2_snapshot`.
    async fn ec2_snapshots(&self) -> Result<Arc<Vec<Value>>, ProviderError> {
        self.memoized("ec2.snapshots", || async move {
            self.ec2_describe(
                "DescribeSnapshots",
                "snapshotSet",
                &[("Owner.1", "self".into()), ("MaxResults", "1000".into())],
            )
            .await
        })
        .await
    }

    async fn gather_volumes(&self) -> Result<Vec<Value>, ProviderError> {
        let snapshotted: HashSet<String> = self
            .ec2_snapshots()
            .await?
            .iter()
            .map(|s| text(s, "volumeId").to_string())
            .collect();
        let volumes = self
            .ec2_describe(
                "DescribeVolumes",
                "volumeSet",
                &[("MaxResults", "500".into())],
            )
            .await?;
        Ok(volumes
            .iter()
            .filter_map(|v| normalize_volume(v, &snapshotted))
            .collect())
    }

    async fn gather_ebs_encryption_by_default(&self) -> Result<Vec<Value>, ProviderError> {
        let doc = self
            .query_call(&EC2, EC2_VERSION, "GetEbsEncryptionByDefault", &[])
            .await?;
        let enabled = doc
            .get("ebsEncryptionByDefault")
            .and_then(as_bool)
            .ok_or_else(|| {
                ProviderError::Api(
                    "EC2 GetEbsEncryptionByDefault: no ebsEncryptionByDefault".into(),
                )
            })?;
        Ok(vec![json!({ "region": self.region, "enabled": enabled })])
    }

    async fn gather_snapshots(&self) -> Result<Vec<Value>, ProviderError> {
        let snapshots = self.ec2_snapshots().await?;
        let rows = self
            .fan_out(snapshots.iter().cloned().collect(), |s: Value| async move {
                let s = &s;
                let permissions = self
                    .query_call(
                        &EC2,
                        EC2_VERSION,
                        "DescribeSnapshotAttribute",
                        &[
                            ("SnapshotId", text(s, "snapshotId").to_string()),
                            ("Attribute", "createVolumePermission".into()),
                        ],
                    )
                    .await?;
                Ok::<_, ProviderError>(normalize_snapshot(s, &permissions))
            })
            .await?;
        Ok(rows.into_iter().flatten().collect())
    }

    async fn gather_images(&self) -> Result<Vec<Value>, ProviderError> {
        let images = self
            .ec2_describe("DescribeImages", "imagesSet", &[("Owner.1", "self".into())])
            .await?;
        Ok(images.iter().filter_map(normalize_image).collect())
    }

    async fn gather_launch_templates(&self) -> Result<Vec<Value>, ProviderError> {
        let templates = self
            .ec2_describe(
                "DescribeLaunchTemplates",
                "launchTemplates",
                &[("MaxResults", "200".into())],
            )
            .await?;
        let rows = self
            .fan_out(templates, |t: Value| async move {
                let t = &t;
                let versions = self
                    .ec2_describe(
                        "DescribeLaunchTemplateVersions",
                        "launchTemplateVersionSet",
                        &[
                            ("LaunchTemplateId", text(t, "launchTemplateId").to_string()),
                            ("LaunchTemplateVersion.1", "$Default".into()),
                        ],
                    )
                    .await?;
                // A template always has a default version; a reply without
                // one is not read as an empty template.
                Ok::<_, ProviderError>(
                    versions
                        .first()
                        .and_then(|v| v.get("launchTemplateData"))
                        .map(|data| normalize_launch_template(t, data)),
                )
            })
            .await?;
        Ok(rows.into_iter().flatten().collect())
    }

    async fn gather_elastic_ips(&self) -> Result<Vec<Value>, ProviderError> {
        let addresses = self
            .ec2_describe("DescribeAddresses", "addressesSet", &[])
            .await?;
        Ok(addresses.iter().map(normalize_elastic_ip).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `DescribeInstances` response, trimmed from the example of
    /// <https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeInstances.html>.
    const DESCRIBE_INSTANCES: &str = r#"<DescribeInstancesResponse xmlns="http://ec2.amazonaws.com/doc/2016-11-15/">
  <requestId>8f7724cf-496f-496e-8fe3-example</requestId>
  <reservationSet><item>
    <reservationId>r-1234567890abcdef0</reservationId>
    <instancesSet><item>
      <instanceId>i-1234567890abcdef0</instanceId>
      <imageId>ami-bff32ccc</imageId>
      <instanceState><code>16</code><name>running</name></instanceState>
      <reason/>
      <instanceType>t2.micro</instanceType>
      <launchTime>2018-05-08T16:46:19.000Z</launchTime>
      <monitoring><state>disabled</state></monitoring>
      <subnetId>subnet-56f5f633</subnetId>
      <vpcId>vpc-11112222</vpcId>
      <privateIpAddress>192.168.1.88</privateIpAddress>
      <ipAddress>54.194.252.215</ipAddress>
      <groupSet><item><groupId>sg-e4076980</groupId><groupName>SecurityGroup1</groupName></item></groupSet>
      <virtualizationType>hvm</virtualizationType>
      <tagSet><item><key>Name</key><value>Server_1</value></item></tagSet>
      <networkInterfaceSet><item><networkInterfaceId>eni-551ba033</networkInterfaceId></item></networkInterfaceSet>
      <metadataOptions><state>applied</state><httpTokens>optional</httpTokens><httpPutResponseHopLimit>1</httpPutResponseHopLimit><httpEndpoint>enabled</httpEndpoint></metadataOptions>
    </item>
    <item>
      <instanceId>i-0598c7d356eba48d7</instanceId>
      <instanceState><code>80</code><name>stopped</name></instanceState>
      <reason>User initiated (2024-01-15 09:30:00 GMT)</reason>
      <monitoring><state>enabled</state></monitoring>
      <iamInstanceProfile><arn>arn:aws:iam::123456789012:instance-profile/app</arn><id>AIPAJ</id></iamInstanceProfile>
      <virtualizationType>hvm</virtualizationType>
      <metadataOptions><state>applied</state><httpTokens>required</httpTokens><httpPutResponseHopLimit>2</httpPutResponseHopLimit><httpEndpoint>enabled</httpEndpoint></metadataOptions>
    </item></instancesSet>
  </item></reservationSet>
</DescribeInstancesResponse>"#;

    fn instances() -> Vec<Value> {
        let doc = parse_xml(DESCRIBE_INSTANCES).unwrap();
        repeated(doc.get("reservationSet"), "item")
            .into_iter()
            .flat_map(|r| repeated(r.get("instancesSet"), "item"))
            .cloned()
            .collect()
    }

    #[test]
    fn normalizes_instances_from_describe_instances() {
        let all = instances();
        let web = normalize_instance(&all[0], false, true).unwrap();
        assert_eq!(web["id"], json!("i-1234567890abcdef0"));
        assert_eq!(web["name"], json!("Server_1"));
        assert_eq!(
            kxn_core::engine::property::get_sub_property(&web, "metadata_options.0.http_tokens"),
            Some(&json!("optional"))
        );
        assert_eq!(web["imdsv2_required"], json!(false));
        assert_eq!(web["associate_public_ip_address"], json!(true));
        assert_eq!(web["detailed_monitoring"], json!(false));
        assert_eq!(web["has_instance_profile"], json!(false));
        assert_eq!(web["network_interface_count"], json!(1));
        assert_eq!(web["user_data_has_secrets"], json!(true));

        let app = normalize_instance(&all[1], true, false).unwrap();
        assert_eq!(app["imdsv2_required"], json!(true));
        assert_eq!(app["associate_public_ip_address"], json!(false));
        assert_eq!(app["detailed_monitoring"], json!(true));
        assert_eq!(app["has_instance_profile"], json!(true));
        assert_eq!(app["termination_protection"], json!(true));
    }

    /// Without `metadataOptions` the IMDS rules would read IMDSv1.
    #[test]
    fn an_instance_without_metadata_options_is_dropped() {
        assert!(normalize_instance(&json!({ "instanceId": "i-1" }), false, false).is_none());
    }

    #[test]
    fn measures_how_long_an_instance_has_been_stopped() {
        let all = instances();
        let now = DateTime::parse_from_rfc3339("2024-03-15T09:30:00Z")
            .unwrap()
            .with_timezone(&Utc);
        assert!(
            normalize_stopped_instance(&all[0], now).is_none(),
            "running"
        );
        let stopped = normalize_stopped_instance(&all[1], now).unwrap();
        assert_eq!(stopped["stopped_days"], json!(60));
        // A stopped instance with no date in its reason is not scored.
        let utc = json!({ "instanceId": "i-3", "instanceState": { "name": "stopped" },
                          "reason": "User initiated (2024-03-14 09:30:00 UTC)" });
        assert_eq!(
            normalize_stopped_instance(&utc, now).unwrap()["stopped_days"],
            json!(1)
        );
        let undated = json!({ "instanceId": "i-2", "instanceState": { "name": "stopped" },
                              "reason": "Server.ScheduledStop: Stopped due to scheduled retirement" });
        assert!(normalize_stopped_instance(&undated, now).is_none());
    }

    /// `DescribeVolumes` example of
    /// <https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeVolumes.html>.
    #[test]
    fn normalizes_volumes_and_joins_their_snapshots() {
        let doc = parse_xml(
            r#"<DescribeVolumesResponse xmlns="http://ec2.amazonaws.com/doc/2016-11-15/">
   <requestId>59dbff89-35bd-4eac-99ed-be587EXAMPLE</requestId>
   <volumeSet>
      <item>
         <volumeId>vol-1234567890abcdef0</volumeId>
         <size>80</size>
         <snapshotId/>
         <availabilityZone>us-east-1a</availabilityZone>
         <status>in-use</status>
         <createTime>YYYY-MM-DDTHH:MM:SS.SSSZ</createTime>
         <attachmentSet>
            <item>
               <volumeId>vol-1234567890abcdef0</volumeId>
               <instanceId>i-1234567890abcdef0</instanceId>
               <device>/dev/sdh</device>
               <status>attached</status>
               <attachTime>YYYY-MM-DDTHH:MM:SS.SSSZ</attachTime>
               <deleteOnTermination>false</deleteOnTermination>
            </item>
         </attachmentSet>
         <volumeType>standard</volumeType>
         <encrypted>true</encrypted>
         <multiAttachEnabled>false</multiAttachEnabled>
      </item>
      <item>
         <volumeId>vol-0abc</volumeId><size>8</size><status>available</status>
         <attachmentSet/><volumeType>gp3</volumeType><encrypted>false</encrypted>
      </item>
   </volumeSet>
</DescribeVolumesResponse>"#,
        )
        .unwrap();
        let snapshotted: HashSet<String> = ["vol-1234567890abcdef0".to_string()].into();
        let vols: Vec<Value> = repeated(doc.get("volumeSet"), "item")
            .into_iter()
            .filter_map(|v| normalize_volume(v, &snapshotted))
            .collect();
        assert_eq!(vols.len(), 2);
        assert_eq!(vols[0]["encrypted"], json!(true));
        assert_eq!(vols[0]["attached"], json!(true));
        assert_eq!(vols[0]["has_snapshot"], json!(true));
        assert_eq!(vols[1]["encrypted"], json!(false));
        assert_eq!(vols[1]["attached"], json!(false));
        assert_eq!(vols[1]["has_snapshot"], json!(false));
        // No `encrypted` element: not a complete volume, not "unencrypted".
        assert!(normalize_volume(&json!({ "volumeId": "v" }), &snapshotted).is_none());
    }

    /// `DescribeSnapshotAttribute` example of
    /// <https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeSnapshotAttribute.html>.
    #[test]
    fn a_snapshot_shared_with_all_is_public() {
        let snap = json!({ "snapshotId": "snap-1234567890abcdef0", "volumeId": "vol-1",
                           "encrypted": "false" });
        let public = parse_xml(
            r#"<DescribeSnapshotAttributeResponse xmlns="http://ec2.amazonaws.com/doc/2016-11-15/">
   <requestId>59dbff89-35bd-4eac-99ed-be587EXAMPLE</requestId>
   <snapshotId>snap-1234567890abcdef0</snapshotId>
   <createVolumePermission>
      <item>
         <group>all</group>
      </item>
   </createVolumePermission>
</DescribeSnapshotAttributeResponse>"#,
        )
        .unwrap();
        let s = normalize_snapshot(&snap, &public).unwrap();
        assert_eq!(s["public"], json!(true));
        assert_eq!(s["encrypted"], json!(false));

        let private = parse_xml(
            "<R><snapshotId>snap-1</snapshotId><createVolumePermission><item><userId>111122223333</userId></item></createVolumePermission></R>",
        )
        .unwrap();
        let s = normalize_snapshot(&snap, &private).unwrap();
        assert_eq!(s["public"], json!(false));
        assert_eq!(s["shared_with_accounts"], json!(["111122223333"]));
        let none =
            parse_xml("<R><snapshotId>snap-1</snapshotId><createVolumePermission/></R>").unwrap();
        assert_eq!(
            normalize_snapshot(&snap, &none).unwrap()["public"],
            json!(false)
        );
    }

    #[test]
    fn normalizes_images_launch_templates_and_addresses() {
        let image = normalize_image(&json!({
            "imageId": "ami-1", "name": "base", "isPublic": "true",
            "blockDeviceMapping": { "item": [
                { "deviceName": "/dev/xvda", "ebs": { "snapshotId": "snap-1", "encrypted": "false" } },
                { "deviceName": "/dev/sdb", "virtualName": "ephemeral0" }
            ]}
        }))
        .unwrap();
        assert_eq!(image["public"], json!(true));
        assert_eq!(image["ebs_snapshot_count"], json!(1));
        assert_eq!(image["unencrypted_ebs_snapshot_count"], json!(1));

        use base64::Engine;
        let lt = normalize_launch_template(
            &json!({ "launchTemplateId": "lt-1", "launchTemplateName": "web", "defaultVersionNumber": "3" }),
            &json!({
                "metadataOptions": { "httpTokens": "required" },
                "networkInterfaceSet": { "item": { "deviceIndex": "0", "associatePublicIpAddress": "true" } },
                "userData": base64::engine::general_purpose::STANDARD.encode("#!/bin/sh\necho hi")
            }),
        );
        assert_eq!(lt["imdsv2_required"], json!(true));
        assert_eq!(lt["associate_public_ip_address"], json!(true));
        assert_eq!(lt["user_data_has_secrets"], json!(false));
        let bare = normalize_launch_template(&json!({ "launchTemplateId": "lt-2" }), &json!({}));
        assert_eq!(bare["imdsv2_required"], json!(false));
        assert_eq!(bare["associate_public_ip_address"], json!(false));

        let eip = normalize_elastic_ip(
            &json!({ "publicIp": "203.0.113.7", "allocationId": "eipalloc-1" }),
        );
        assert_eq!(eip["associated"], json!(false));
        let used = normalize_elastic_ip(&json!({ "publicIp": "203.0.113.8",
            "allocationId": "eipalloc-2", "associationId": "eipassoc-1", "instanceId": "i-1" }));
        assert_eq!(used["associated"], json!(true));
    }
}
