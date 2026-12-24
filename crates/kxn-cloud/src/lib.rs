//! Read-only access to Azure, AWS, Google Cloud and Kubernetes.
//!
//! The part of kxn that talks to the clouds, without its rules, its databases
//! or its other providers, so that another program can embed it. It only
//! contacts the clouds' own API and sign-in addresses; it sends nothing to
//! anyone else, and keeps nothing on disk.

pub mod aws;
pub mod aws_sigv4;
pub mod aws_xml;
pub mod azure_arm;
pub mod azure_cis;
pub mod error;
pub mod gcp_compute;
pub mod http;
pub mod kube;
pub mod kubeconfig;

/// The HTTP library, for callers that use [`http::shared_client`].
pub use reqwest;
