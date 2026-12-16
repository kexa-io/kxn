//! EFS file systems (encryption, automatic backups, file system policy) and
//! access points. Native REST-JSON API (`elasticfilesystem.<region>.amazonaws.com`,
//! 2015-02-01).

use super::prelude::*;
use super::respolicy::{parse_policy, policy_denies_insecure_transport, policy_is_public};
use super::restjson::{is_aws_error, segment};

pub(super) const OBJECTS: &[AwsObject] = &[
    AwsObject::native("aws_efs_file_system", |p, _| {
        Box::pin(p.gather_efs_file_systems())
    }),
    AwsObject::native("aws_efs_access_point", |p, _| {
        Box::pin(p.gather_efs_access_points())
    }),
];

const EFS: Service = Service {
    env_id: "EFS",
    signing_name: "elasticfilesystem",
    host: Host::Regional("elasticfilesystem"),
};

/// `backup` is the BackupPolicy status (`None`: no policy, i.e. disabled);
/// `policy` the file system policy (`None`: the default policy, which grants
/// every client that can reach a mount target full access).
fn file_system_object(fs: &Value, backup: Option<&str>, policy: Option<&Value>) -> Option<Value> {
    Some(json!({
        "id": fs.get("FileSystemId").and_then(|v| v.as_str())?,
        "arn": fs.get("FileSystemArn").cloned().unwrap_or(Value::Null),
        "name": fs.get("Name").cloned().unwrap_or(Value::Null),
        "encrypted": as_bool(fs.get("Encrypted")?)?,
        "kms_key_id": fs.get("KmsKeyId").and_then(|v| v.as_str()).unwrap_or_default(),
        "backup_policy_enabled": backup == Some("ENABLED"),
        "policy_exists": policy.is_some(),
        "policy_public": policy.is_some_and(policy_is_public),
        "policy_denies_insecure_transport": policy
            .is_some_and(|p| policy_denies_insecure_transport(p, "elasticfilesystem")),
    }))
}

fn access_point_object(ap: &Value) -> Option<Value> {
    let path = ap
        .pointer("/RootDirectory/Path")
        .and_then(|v| v.as_str())
        .unwrap_or("/");
    Some(json!({
        "id": ap.get("AccessPointId").and_then(|v| v.as_str())?,
        "file_system_id": ap.get("FileSystemId").cloned().unwrap_or(Value::Null),
        "root_directory": path,
        "root_directory_is_root": path == "/",
        "posix_user_enforced": ap.pointer("/PosixUser/Uid").is_some(),
    }))
}

impl AwsProvider {
    /// Every page of an EFS listing, `Marker`/`NextMarker` paginated.
    async fn efs_list(&self, path: &str, key: &str) -> Result<Vec<Value>, ProviderError> {
        let mut out = Vec::new();
        let mut marker: Option<String> = None;
        loop {
            let mut query = vec![("MaxItems".to_string(), "100".to_string())];
            if let Some(m) = &marker {
                query.push(("Marker".to_string(), m.clone()));
            }
            let page = self.rest_json(&EFS, "GET", path, &query, None).await?;
            out.extend(
                page.get(key)
                    .and_then(|v| v.as_array())
                    .cloned()
                    .unwrap_or_default(),
            );
            marker = page
                .get("NextMarker")
                .and_then(|v| v.as_str())
                .filter(|m| !m.is_empty())
                .map(String::from);
            if marker.is_none() {
                return Ok(out);
            }
        }
    }

    async fn gather_efs_file_systems(&self) -> Result<Vec<Value>, ProviderError> {
        let file_systems = self
            .efs_list("/2015-02-01/file-systems", "FileSystems")
            .await?;
        let mut out = Vec::new();
        for fs in &file_systems {
            let Some(id) = fs.get("FileSystemId").and_then(|v| v.as_str()) else {
                continue;
            };
            let base = format!("/2015-02-01/file-systems/{}", segment(id));
            // Documented: PolicyNotFound when no backup policy / no file system
            // policy has ever been set.
            let backup = match self
                .rest_json(&EFS, "GET", &format!("{base}/backup-policy"), &[], None)
                .await
            {
                Ok(b) => b
                    .pointer("/BackupPolicy/Status")
                    .and_then(|v| v.as_str())
                    .map(String::from),
                Err(e) if is_aws_error(&e, "PolicyNotFound") => None,
                Err(e) => return Err(e),
            };
            let policy = match self
                .rest_json(&EFS, "GET", &format!("{base}/policy"), &[], None)
                .await
            {
                Ok(p) => p
                    .get("Policy")
                    .and_then(|v| v.as_str())
                    .and_then(parse_policy),
                Err(e) if is_aws_error(&e, "PolicyNotFound") => None,
                Err(e) => return Err(e),
            };
            if let Some(row) = file_system_object(fs, backup.as_deref(), policy.as_ref()) {
                out.push(row);
            }
        }
        Ok(out)
    }

    async fn gather_efs_access_points(&self) -> Result<Vec<Value>, ProviderError> {
        let mut out = Vec::new();
        let mut token: Option<String> = None;
        loop {
            let mut query = vec![("MaxResults".to_string(), "100".to_string())];
            if let Some(t) = &token {
                query.push(("NextToken".to_string(), t.clone()));
            }
            let page = self
                .rest_json(&EFS, "GET", "/2015-02-01/access-points", &query, None)
                .await?;
            out.extend(
                page.get("AccessPoints")
                    .and_then(|v| v.as_array())
                    .into_iter()
                    .flatten()
                    .filter_map(access_point_object),
            );
            token = page
                .get("NextToken")
                .and_then(|v| v.as_str())
                .filter(|t| !t.is_empty())
                .map(String::from);
            if token.is_none() {
                return Ok(out);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// DescribeFileSystems example of the EFS API reference:
    /// https://docs.aws.amazon.com/efs/latest/ug/API_DescribeFileSystems.html
    #[test]
    fn reads_a_documented_file_system() {
        let fs = json!({"OwnerId": "251839141158", "CreationToken": "console-d7f56c5f",
            "FileSystemId": "fs-01234567", "FileSystemArn": "arn:aws:elasticfilesystem:us-west-2:251839141158:file-system/fs-01234567",
            "LifeCycleState": "available", "Name": "MyFileSystem", "NumberOfMountTargets": 1,
            "PerformanceMode": "generalPurpose", "Encrypted": true,
            "KmsKeyId": "arn:aws:kms:us-west-2:251839141158:key/MyKey"});
        let row = file_system_object(&fs, None, None).unwrap();
        assert_eq!(row["encrypted"], json!(true));
        assert_eq!(row["backup_policy_enabled"], json!(false));
        assert_eq!(row["policy_exists"], json!(false));
        let policy = json!({"Statement": [{"Effect": "Deny", "Principal": {"AWS": "*"},
            "Action": "*", "Condition": {"Bool": {"aws:SecureTransport": "false"}}}]});
        let row = file_system_object(&fs, Some("ENABLED"), Some(&policy)).unwrap();
        assert_eq!(row["backup_policy_enabled"], json!(true));
        assert_eq!(row["policy_denies_insecure_transport"], json!(true));
        assert_eq!(row["policy_public"], json!(false));
    }

    /// DescribeAccessPoints response shape:
    /// https://docs.aws.amazon.com/efs/latest/ug/API_DescribeAccessPoints.html
    #[test]
    fn an_access_point_on_the_root_without_posix_user() {
        let ap = access_point_object(&json!({"AccessPointId": "fsap-1", "FileSystemId": "fs-1",
            "RootDirectory": {"Path": "/"}}))
        .unwrap();
        assert_eq!(ap["root_directory_is_root"], json!(true));
        assert_eq!(ap["posix_user_enforced"], json!(false));
        let ap = access_point_object(&json!({"AccessPointId": "fsap-2", "FileSystemId": "fs-1",
            "RootDirectory": {"Path": "/app"}, "PosixUser": {"Uid": 1000, "Gid": 1000}}))
        .unwrap();
        assert_eq!(ap["root_directory_is_root"], json!(false));
        assert_eq!(ap["posix_user_enforced"], json!(true));
    }
}
