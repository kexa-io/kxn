pub mod aws;
pub mod azure;
pub mod cassandra;
mod azure_arg;
mod azure_arg_types;
pub(crate) mod azure_cis;
pub(crate) mod oscfg;
#[cfg(unix)]
pub mod docker;
pub mod gcp;
mod gcp_asset_types;
pub(crate) mod gcp_assets;
pub mod helm;
pub mod image_ref;
pub mod googleworkspace;
pub(crate) mod googleworkspace_policy;
pub mod http;
pub mod grpc;
pub mod m365;
pub(crate) mod m365_cis;
pub mod microsoft_graph;
pub mod mongodb;
pub mod mysql;
pub mod postgresql;
pub mod ssh;
pub mod netdev;
pub mod windows;
pub mod kubernetes;
pub mod kubernetes_log_tail;
pub mod github;
pub mod forgejo;
pub mod gitlab;
pub mod cve_feeds;
pub mod local;
pub mod prometheus;

#[cfg(feature = "oracle")]
pub mod oracle;

use crate::error::ProviderError;
use crate::traits::Provider;
use serde_json::Value;


/// Every native provider kxn can be built with, including the ones this build
/// left out (`docker` is unix-only, `oracle` is behind a feature). Used to tell
/// "this provider is not compiled in" apart from "nothing produces this object".
pub const ALL_NATIVE_PROVIDERS: &[&str] = &[
    "aws", "azure", "cassandra", "cve", "docker", "forgejo", "gcp", "github", "gitlab", "googleworkspace", "grpc", "helm", "http", "kubernetes",
    "local", "m365", "microsoft.graph", "mongodb", "mysql", "oracle", "postgresql", "prometheus", "ssh",
];

/// What each native provider can produce, without constructing it — no
/// credentials, no network, no connection. This is the catalogue a rule's
/// `object` is checked against: a rule naming something no provider produces is
/// never evaluated, and today that silence is indistinguishable from "this
/// resource is compliant".
pub fn native_catalog() -> Vec<(&'static str, &'static [&'static str])> {
    let mut catalog: Vec<(&'static str, &'static [&'static str])> = vec![
        ("aws", aws::RESOURCE_TYPES.as_slice()),
        ("azure", azure::RESOURCE_TYPES.as_slice()),
        ("cassandra", cassandra::RESOURCE_TYPES),
        ("cve", cve_feeds::RESOURCE_TYPES),
        ("forgejo", forgejo::RESOURCE_TYPES),
        ("gcp", gcp::RESOURCE_TYPES.as_slice()),
        ("github", github::RESOURCE_TYPES),
        ("gitlab", gitlab::RESOURCE_TYPES),
        ("googleworkspace", googleworkspace::RESOURCE_TYPES),
        ("grpc", grpc::RESOURCE_TYPES),
        ("helm", helm::RESOURCE_TYPES),
        ("http", http::RESOURCE_TYPES),
        ("kubernetes", kubernetes::RESOURCE_TYPES),
        ("local", local::RESOURCE_TYPES),
        ("m365", m365::RESOURCE_TYPES.as_slice()),
        ("microsoft.graph", microsoft_graph::RESOURCE_TYPES),
        ("mongodb", mongodb::RESOURCE_TYPES),
        ("mysql", mysql::RESOURCE_TYPES),
        ("postgresql", postgresql::RESOURCE_TYPES),
        ("prometheus", prometheus::RESOURCE_TYPES),
        ("ssh", ssh::RESOURCE_TYPES),
    ];
    #[cfg(unix)]
    catalog.push(("docker", docker::RESOURCE_TYPES));
    #[cfg(feature = "oracle")]
    catalog.push(("oracle", oracle::RESOURCE_TYPES));
    catalog.sort_by_key(|(name, _)| *name);
    catalog
}

/// Names of all built-in native providers.
pub fn native_provider_names() -> Vec<&'static str> {
    // Derived from the catalogue rather than listed again: this was a fourth
    // hand-maintained copy of the provider list, and it is how `aws` ended up
    // wired into the dispatcher, the catalogue and the URI parser while every
    // `aws://` target still answered "provider is not available".
    native_catalog().into_iter().map(|(name, _)| name).collect()
}

/// The canonical name of a native provider, alias or not (`gws` →
/// `googleworkspace`, `gitea` → `forgejo`, `k8s` → `kubernetes`…), or `None`
/// if this build has no such provider.
///
/// `create_native_provider` accepted the aliases, but `kxn gather`, `kxn
/// watch` and the MCP tools checked the name against the canonical list first,
/// so a documented alias was answered "unknown provider" before it got there.
pub fn canonical_provider_name(name: &str) -> Option<&'static str> {
    let canonical = match name {
        "azurerm" => "azure",
        "k8s" => "kubernetes",
        "gh" => "github",
        "gitea" => "forgejo",
        "google" => "gcp",
        "gws" => "googleworkspace",
        "microsoft365" | "o365" => "m365",
        "msgraph" => "microsoft.graph",
        "prom" => "prometheus",
        other => other,
    };
    native_provider_names().into_iter().find(|n| *n == canonical)
}

/// Create a native provider by name.
pub fn create_native_provider(
    name: &str,
    config: Value,
) -> Result<Box<dyn Provider>, ProviderError> {
    match name {
        "aws" => Ok(Box::new(aws::AwsProvider::new(config)?)),
        "azure" | "azurerm" => Ok(Box::new(azure::AzureProvider::new(config)?)),
        "cassandra" => Ok(Box::new(cassandra::CassandraProvider::new(config)?)),
        "cve" => Ok(Box::new(cve_feeds::CveFeedsProvider::new(config)?)),
        #[cfg(unix)]
        "docker" => Ok(Box::new(docker::DockerProvider::new(config)?)),
        "http" => Ok(Box::new(http::HttpProvider::new(config)?)),
        "grpc" => Ok(Box::new(grpc::GrpcProvider::new(config)?)),
        "helm" => Ok(Box::new(helm::HelmProvider::new(config)?)),
        "mongodb" => Ok(Box::new(mongodb::MongodbProvider::new(config)?)),
        "mysql" => Ok(Box::new(mysql::MySqlProvider::new(config)?)),
        "postgresql" => Ok(Box::new(postgresql::PostgresqlProvider::new(config)?)),
        "ssh" => Ok(Box::new(ssh::SshProvider::new(config)?)),
        "local" => Ok(Box::new(local::LocalProvider::new(config)?)),
        "kubernetes" | "k8s" => Ok(Box::new(kubernetes::KubernetesProvider::new(config)?)),
        "github" | "gh" => Ok(Box::new(github::GithubProvider::new(config)?)),
        "forgejo" | "gitea" => Ok(Box::new(forgejo::ForgejoProvider::new(config)?)),
        "gitlab" => Ok(Box::new(gitlab::GitlabProvider::new(config)?)),
        "gcp" | "google" => Ok(Box::new(gcp::GcpProvider::new(config)?)),
        "googleworkspace" | "gws" => {
            Ok(Box::new(googleworkspace::GoogleWorkspaceProvider::new(config)?))
        }
        "m365" | "microsoft365" | "o365" => Ok(Box::new(m365::M365Provider::new(config)?)),
        "microsoft.graph" | "msgraph" => Ok(Box::new(microsoft_graph::MicrosoftGraphProvider::new(config)?)),
        "prometheus" | "prom" => Ok(Box::new(prometheus::PrometheusProvider::new(config)?)),
        #[cfg(feature = "oracle")]
        "oracle" => Ok(Box::new(oracle::OracleProvider::new(config)?)),
        _ => Err(ProviderError::NotFound(format!(
            "Unknown native provider: {}",
            name
        ))),
    }
}

#[cfg(test)]
mod catalogue_tests {
    use super::*;

    #[test]
    fn aliases_resolve_to_constructible_providers() {
        for (alias, canonical) in [
            ("gws", "googleworkspace"),
            ("gitea", "forgejo"),
            ("k8s", "kubernetes"),
            ("gh", "github"),
            ("msgraph", "microsoft.graph"),
            ("prom", "prometheus"),
            ("o365", "m365"),
            ("azurerm", "azure"),
            ("google", "gcp"),
        ] {
            assert_eq!(canonical_provider_name(alias), Some(canonical), "{alias}");
        }
        assert_eq!(canonical_provider_name("kubernetes"), Some("kubernetes"));
        assert_eq!(canonical_provider_name("nope"), None);
    }

    /// Every provider the catalogue advertises must be constructible by name.
    /// Construction is allowed to fail on missing credentials — what it must
    /// never do is answer "unknown provider", which is what a name present in
    /// one list and absent from another looks like to a user.
    #[test]
    fn every_catalogued_provider_is_known_to_the_dispatcher() {
        for name in native_provider_names() {
            if let Err(ProviderError::NotFound(msg)) =
                create_native_provider(name, serde_json::json!({}))
            {
                assert!(
                    !msg.contains("Unknown native provider"),
                    "{name} is catalogued but the dispatcher does not know it"
                );
            }
        }
    }

    /// The same, from the other side: a provider the dispatcher builds but the
    /// catalogue omits produces objects no rule can ever be matched against.
    #[test]
    fn the_catalogue_and_the_build_list_agree() {
        let catalogued: std::collections::BTreeSet<_> = native_provider_names().into_iter().collect();
        for name in ALL_NATIVE_PROVIDERS {
            #[cfg(not(unix))]
            if *name == "docker" {
                continue;
            }
            #[cfg(not(feature = "oracle"))]
            if *name == "oracle" {
                continue;
            }
            assert!(catalogued.contains(name), "{name} is built but not catalogued");
        }
    }
}
