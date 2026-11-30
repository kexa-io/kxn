//! ECS clusters, services and task definitions (`awsJson1.1`,
//! `AmazonEC2ContainerServiceV20141113`).
//!
//! Task definitions are read as the latest ACTIVE revision of every family,
//! which is what a new deployment of the family runs.
//!
//! API reference: <https://docs.aws.amazon.com/AmazonECS/latest/APIReference/>.

use super::prelude::*;
use super::scan_helpers::env_var_holds_secret;

const ECS: Service = Service {
    env_id: "ECS",
    signing_name: "ecs",
    host: Host::Regional("ecs"),
};
const TARGET: &str = "AmazonEC2ContainerServiceV20141113";

pub(super) const OBJECTS: &[AwsObject] = &[
    AwsObject::native("aws_ecs_cluster", |p, _| Box::pin(p.gather_ecs_clusters())),
    AwsObject::native("aws_ecs_service", |p, _| Box::pin(p.gather_ecs_services())),
    AwsObject::native("aws_ecs_task_definition", |p, _| {
        Box::pin(p.gather_ecs_task_definitions())
    }),
];

fn s<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(|x| x.as_str()).unwrap_or_default()
}

fn array<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    v.get(key)
        .and_then(|x| x.as_array())
        .map(Vec::as_slice)
        .unwrap_or_default()
}

fn normalize_cluster(c: &Value) -> Value {
    let insights = array(c, "settings")
        .iter()
        .find(|st| s(st, "name") == "containerInsights")
        .map(|st| s(st, "value"))
        .unwrap_or("disabled");
    json!({
        "name": s(c, "clusterName"),
        "arn": s(c, "clusterArn"),
        "container_insights": insights,
        // `enhanced` is Container Insights with enhanced observability.
        "container_insights_enabled": matches!(insights, "enabled" | "enhanced"),
    })
}

fn normalize_service(svc: &Value, cluster: &str) -> Value {
    let launch_type = s(svc, "launchType");
    let capacity_fargate = array(svc, "capacityProviderStrategy")
        .iter()
        .any(|c| s(c, "capacityProvider").starts_with("FARGATE"));
    json!({
        "name": s(svc, "serviceName"),
        "arn": s(svc, "serviceArn"),
        "cluster": cluster,
        "launch_type": launch_type,
        "fargate": launch_type == "FARGATE" || capacity_fargate,
        "platform_version": s(svc, "platformVersion"),
        "assign_public_ip": svc
            .pointer("/networkConfiguration/awsvpcConfiguration/assignPublicIp")
            .and_then(|v| v.as_str()) == Some("ENABLED"),
    })
}

fn runs_as_root(container: &Value) -> bool {
    let user = s(container, "user");
    // No `user` runs as the image's user, which is root unless the image
    // says otherwise; `0`, `root`, `0:0` and `root:root` are root.
    user.is_empty() || matches!(user.split(':').next(), Some("0") | Some("root"))
}

fn container_names(containers: &[Value], pred: impl Fn(&Value) -> bool) -> Vec<&str> {
    containers
        .iter()
        .filter(|c| pred(c))
        .map(|c| s(c, "name"))
        .collect()
}

fn normalize_task_definition(td: &Value) -> Value {
    let containers = array(td, "containerDefinitions");
    let privileged = container_names(containers, |c| {
        c.get("privileged").and_then(as_bool) == Some(true)
    });
    let writable_root = container_names(containers, |c| {
        c.get("readonlyRootFilesystem").and_then(as_bool) != Some(true)
    });
    let no_logging = container_names(containers, |c| {
        c.pointer("/logConfiguration/logDriver")
            .and_then(|v| v.as_str())
            .is_none_or(str::is_empty)
    });
    let network_mode = s(td, "networkMode");
    let host_network_root = if network_mode == "host" {
        container_names(containers, |c| {
            c.get("privileged").and_then(as_bool) != Some(true) && runs_as_root(c)
        })
    } else {
        Vec::new()
    };
    let mut secrets: Vec<String> = containers
        .iter()
        .flat_map(|c| {
            array(c, "environment")
                .iter()
                .filter(|e| env_var_holds_secret(s(e, "name"), s(e, "value")))
                .map(move |e| format!("{}/{}", s(c, "name"), s(e, "name")))
        })
        .collect();
    secrets.sort();
    json!({
        "arn": s(td, "taskDefinitionArn"),
        "family": s(td, "family"),
        "revision": td.get("revision").cloned().unwrap_or(Value::Null),
        // Absent: `bridge` on EC2 (Linux), `awsvpc` on Fargate. Neither is host.
        "network_mode": network_mode,
        // Absent pid/ipc mode: the task gets its own namespace.
        "pid_mode": s(td, "pidMode"),
        "ipc_mode": s(td, "ipcMode"),
        "privileged_containers": privileged,
        "writable_root_filesystem_containers": writable_root,
        "containers_without_logging": no_logging,
        "host_network_root_containers": host_network_root,
        "env_secret_variables": secrets,
    })
}

impl AwsProvider {
    async fn ecs_call(&self, operation: &str, body: Value) -> Result<Value, ProviderError> {
        self.json_call(&ECS, "1.1", &format!("{TARGET}.{operation}"), &body)
            .await
    }

    /// Every string of a `List*` call, following `nextToken`.
    async fn ecs_list(
        &self,
        operation: &str,
        key: &str,
        body: Value,
    ) -> Result<Vec<String>, ProviderError> {
        let mut out = Vec::new();
        let mut token: Option<String> = None;
        loop {
            let mut page = body.clone();
            if let Some(t) = &token {
                page["nextToken"] = json!(t);
            }
            let answer = self.ecs_call(operation, page).await?;
            out.extend(
                array(&answer, key)
                    .iter()
                    .filter_map(|v| v.as_str().map(String::from)),
            );
            token = answer
                .get("nextToken")
                .and_then(|v| v.as_str())
                .filter(|t| !t.is_empty())
                .map(String::from);
            if token.is_none() {
                return Ok(out);
            }
        }
    }

    async fn ecs_cluster_arns(&self) -> Result<Arc<Vec<String>>, ProviderError> {
        self.memoized("ecs.cluster_arns", || async move {
            self.ecs_list("ListClusters", "clusterArns", json!({}))
                .await
        })
        .await
    }

    async fn gather_ecs_clusters(&self) -> Result<Vec<Value>, ProviderError> {
        let arns = self.ecs_cluster_arns().await?;
        let mut out = Vec::new();
        for chunk in arns.chunks(100) {
            let answer = self
                .ecs_call(
                    "DescribeClusters",
                    json!({ "clusters": chunk, "include": ["SETTINGS"] }),
                )
                .await?;
            out.extend(array(&answer, "clusters").iter().map(normalize_cluster));
        }
        Ok(out)
    }

    async fn gather_ecs_services(&self) -> Result<Vec<Value>, ProviderError> {
        let clusters = self.ecs_cluster_arns().await?;
        let mut out = Vec::new();
        for cluster in clusters.iter() {
            let services = self
                .ecs_list(
                    "ListServices",
                    "serviceArns",
                    json!({ "cluster": cluster, "maxResults": 100 }),
                )
                .await?;
            for chunk in services.chunks(10) {
                let answer = self
                    .ecs_call(
                        "DescribeServices",
                        json!({ "cluster": cluster, "services": chunk }),
                    )
                    .await?;
                out.extend(
                    array(&answer, "services")
                        .iter()
                        .map(|svc| normalize_service(svc, cluster)),
                );
            }
        }
        Ok(out)
    }

    async fn gather_ecs_task_definitions(&self) -> Result<Vec<Value>, ProviderError> {
        let families = self
            .ecs_list(
                "ListTaskDefinitionFamilies",
                "families",
                json!({ "status": "ACTIVE", "maxResults": 100 }),
            )
            .await?;
        self.fan_out(families, |family| async move {
            // A family name resolves to its latest ACTIVE revision.
            let answer = self
                .ecs_call(
                    "DescribeTaskDefinition",
                    json!({ "taskDefinition": family }),
                )
                .await?;
            let td = answer.get("taskDefinition").ok_or_else(|| {
                ProviderError::Api(format!(
                    "ECS DescribeTaskDefinition {family}: no taskDefinition"
                ))
            })?;
            Ok(normalize_task_definition(td))
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A `DescribeTaskDefinition` answer shaped as in
    /// <https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_DescribeTaskDefinition.html>.
    #[test]
    fn normalizes_a_task_definition() {
        let td = json!({
            "taskDefinitionArn": "arn:aws:ecs:us-east-1:012345678910:task-definition/hello_world:8",
            "family": "hello_world",
            "revision": 8,
            "networkMode": "host",
            "pidMode": "host",
            "containerDefinitions": [
                { "name": "wordpress", "image": "wordpress", "privileged": true,
                  "environment": [ { "name": "WORDPRESS_DB_PASSWORD", "value": "s3cr3tPassw0rd" },
                                   { "name": "WORDPRESS_DB_HOST", "value": "mysql" } ],
                  "logConfiguration": { "logDriver": "awslogs" } },
                { "name": "mysql", "image": "mysql", "user": "999",
                  "readonlyRootFilesystem": true,
                  "environment": [ { "name": "MYSQL_ROOT_PASSWORD_FILE", "value": "/run/secrets/db" } ] },
                { "name": "sidecar", "image": "busybox" }
            ]
        });
        let n = normalize_task_definition(&td);
        assert_eq!(n["privileged_containers"], json!(["wordpress"]));
        assert_eq!(n["pid_mode"], json!("host"));
        assert_eq!(
            n["env_secret_variables"],
            json!(["wordpress/WORDPRESS_DB_PASSWORD"])
        );
        assert_eq!(
            n["writable_root_filesystem_containers"],
            json!(["wordpress", "sidecar"])
        );
        assert_eq!(n["containers_without_logging"], json!(["mysql", "sidecar"]));
        // Host networking: the non-privileged containers running as root.
        assert_eq!(n["host_network_root_containers"], json!(["sidecar"]));
    }

    /// `DescribeClusters` / `DescribeServices` shapes from the ECS API reference.
    #[test]
    fn normalizes_clusters_and_services() {
        let c = normalize_cluster(&json!({ "clusterName": "default",
            "settings": [ { "name": "containerInsights", "value": "enhanced" } ] }));
        assert_eq!(c["container_insights_enabled"], json!(true));
        let off = normalize_cluster(&json!({ "clusterName": "dev", "settings": [] }));
        assert_eq!(off["container_insights_enabled"], json!(false));

        let svc = normalize_service(
            &json!({ "serviceName": "web", "launchType": "FARGATE", "platformVersion": "1.3.0",
                     "networkConfiguration": { "awsvpcConfiguration": {
                        "subnets": ["subnet-1"], "assignPublicIp": "ENABLED" } } }),
            "arn:aws:ecs:us-east-1:012345678910:cluster/default",
        );
        assert_eq!(svc["fargate"], json!(true));
        assert_eq!(svc["assign_public_ip"], json!(true));
        assert_eq!(svc["platform_version"], json!("1.3.0"));
    }
}
