//! Pulumi programs, scanned before deployment.
//!
//! A Pulumi program is TypeScript, Python, Go, C#, Java or YAML, so kxn does
//! not read the code: it lets Pulumi run the program in preview mode and
//! reads the resource graph the program *would* create — each resource's type
//! token (`aws:s3/bucketV2:BucketV2`), its inputs and the resources each input
//! depends on. Nothing is deployed and no cloud credential is used: the
//! preview runs against a throwaway stack in a temporary local backend, with
//! fake credentials and the provider options that skip account lookups (see
//! [`cli`]). Already produced JSON is read as is — `pulumi preview --json`
//! output for CI, `pulumi stack export` for a deployed stack — and a Pulumi
//! YAML program can be read without the CLI at all ([`source::yaml_program`]).
//!
//! The resources are then mapped ([`aws`], [`azure`], [`gcp`],
//! [`kubernetes`]) onto the objects kxn's existing rule packs read, in the
//! shapes the live providers produce, so the same rules judge the code and
//! the deployed infrastructure. Values a preview cannot know (an ID, an ARN, a
//! setting the cloud picks at creation) are listed as unknown on the record,
//! and the scan gives no verdict to a rule that depends on one.

pub mod cli;
pub mod source;

mod aws;
mod azure;
mod gcp;
mod kubernetes;
pub(crate) mod record;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde_json::{Map, Value};

use crate::error::ProviderError;

pub use record::UNKNOWN;

/// The rule-pack providers a Pulumi program can produce objects for.
pub const CLOUDS: &[&str] = &["aws", "azure", "gcp", "kubernetes"];

/// One resource of the program.
#[derive(Debug, Clone)]
pub struct Resource {
    pub urn: String,
    /// The type token as Pulumi wrote it (`aws:s3/bucketV2:BucketV2`).
    pub type_token: String,
    /// `package:module:Type`, without the module's file part or API version
    /// (`aws:s3:BucketV2`, `kubernetes:apps:Deployment`,
    /// `azure-native:storage:StorageAccount`), so the long and the short forms
    /// of a token, and every API version of an Azure type, match the same way.
    pub key: String,
    /// The logical name given in the program (the URN's last segment).
    pub name: String,
    /// The inputs, plain (see [`record::clean`]); unknowns are [`UNKNOWN`].
    pub inputs: Value,
    /// Input name → URNs of the resources that input's value comes from.
    pub deps: BTreeMap<String, Vec<String>>,
    pub parent: Option<String>,
    /// Where the program declares it (`index.ts:12`), when known.
    pub source: Option<String>,
}

impl Resource {
    pub fn new(urn: &str, type_token: &str, inputs: &Value) -> Self {
        Resource {
            urn: urn.to_string(),
            type_token: type_token.to_string(),
            key: type_key(type_token),
            name: urn.rsplit("::").next().unwrap_or(urn).to_string(),
            inputs: record::clean(inputs),
            deps: BTreeMap::new(),
            parent: None,
            source: None,
        }
    }

    pub(crate) fn input(&self, path: &str) -> record::In<'_> {
        record::input(&self.inputs, path)
    }

    /// Does the value of `input` come from `other`?
    fn depends_on(&self, input: &str, other: &Resource) -> bool {
        self.deps.get(input).is_some_and(|urns| urns.contains(&other.urn))
    }
}

/// `aws:s3/bucketV2:BucketV2` → `aws:s3:BucketV2`.
pub fn type_key(token: &str) -> String {
    let mut parts = token.splitn(3, ':');
    match (parts.next(), parts.next(), parts.next()) {
        (Some(pkg), Some(module), Some(ty)) => {
            let module = module.split('/').next().unwrap_or(module);
            format!("{pkg}:{module}:{ty}")
        }
        _ => token.to_string(),
    }
}

/// Where the resources came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceKind {
    /// `pulumi preview --json`, run by kxn or read from a file.
    Preview,
    /// `pulumi stack export`: a deployed stack's state.
    StackExport,
    /// A Pulumi YAML program read directly, without the CLI.
    YamlProgram,
}

impl SourceKind {
    pub fn label(self) -> &'static str {
        match self {
            SourceKind::Preview => "pulumi preview",
            SourceKind::StackExport => "pulumi stack export",
            SourceKind::YamlProgram => "Pulumi YAML program (read without the CLI)",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Program {
    pub kind: SourceKind,
    pub resources: Vec<Resource>,
    /// Things the operator should know about how the program was read.
    pub notes: Vec<String>,
}

/// What `pulumi://` names, and how to read it.
#[derive(Debug, Clone, Default)]
pub struct Target {
    /// A project directory, or a file: preview JSON, stack export or Pulumi.yaml.
    pub path: PathBuf,
    /// Read this `pulumi preview --json` output instead of running Pulumi.
    pub preview_file: Option<PathBuf>,
    /// Copy the plain (non-secret) values of `Pulumi.<stack>.yaml` into the
    /// throwaway stack's config.
    pub stack: Option<String>,
    /// AWS region of the default provider (`aws:region`), when the program or
    /// the stack config does not set one.
    pub region: Option<String>,
    /// The AWS account the program deploys to, for the cross-account trust
    /// check (`aws-iam-no-cross-account-confused-deputy`).
    pub account_id: Option<String>,
    /// Read a Pulumi YAML program without running the CLI.
    pub offline: bool,
}

impl Target {
    /// `pulumi://./infra`, `pulumi:///abs/infra?stack=dev`,
    /// `pulumi://preview.json`.
    pub fn from_uri(uri: &str) -> Result<Self, ProviderError> {
        let rest = uri
            .strip_prefix("pulumi://")
            .ok_or_else(|| ProviderError::InvalidConfig(format!("not a pulumi:// URI: {uri}")))?;
        let (path, query) = rest.split_once('?').unwrap_or((rest, ""));
        let path = urlencoding::decode(path).map(|p| p.into_owned()).unwrap_or_else(|_| path.to_string());
        let mut t = Target {
            path: PathBuf::from(if path.is_empty() { "." } else { path.as_str() }),
            ..Default::default()
        };
        for (k, v) in url::form_urlencoded::parse(query.as_bytes()) {
            match k.as_ref() {
                "stack" => t.stack = Some(v.into_owned()),
                "region" => t.region = Some(v.into_owned()),
                "account_id" | "account" => t.account_id = Some(v.into_owned()),
                "preview" | "preview_file" => t.preview_file = Some(PathBuf::from(v.as_ref())),
                "offline" => t.offline = matches!(v.as_ref(), "true" | "1" | "yes"),
                other => {
                    return Err(ProviderError::InvalidConfig(format!(
                        "unknown pulumi:// parameter '{other}'; supported: stack, region, account_id, preview, offline"
                    )))
                }
            }
        }
        Ok(t)
    }
}

/// Read the program's resources: from a JSON file, from a YAML program, or by
/// running `pulumi preview`. Blocking (it may run the Pulumi CLI for minutes).
pub fn load(target: &Target) -> Result<Program, ProviderError> {
    // A YAML program's preview carries no source position of its own: the
    // project next to the JSON (or named by the URI) gives the lines.
    let with_yaml_lines = |mut p: Program, dir: &Path| {
        if let Some(project) = source::project_file(dir) {
            if source::project_runtime(&project) == "yaml" {
                source::annotate_yaml_sources(&mut p.resources, &project);
            }
        }
        p
    };
    let path = &target.path;
    if let Some(file) = &target.preview_file {
        let p = source::read_json_file(file)?;
        let dir = if path.is_dir() { path.as_path() } else { file.parent().unwrap_or(Path::new(".")) };
        return Ok(with_yaml_lines(p, dir));
    }
    if path.is_file() {
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or_default();
        if name == "Pulumi.yaml" || name == "Pulumi.yml" {
            return load_dir(path.parent().unwrap_or(Path::new(".")), target);
        }
        let p = source::read_json_file(path)?;
        return Ok(with_yaml_lines(p, path.parent().unwrap_or(Path::new("."))));
    }
    if path.is_dir() {
        return load_dir(path, target);
    }
    Err(ProviderError::InvalidConfig(format!(
        "{}: no such Pulumi project directory or file",
        path.display()
    )))
}

fn load_dir(dir: &Path, target: &Target) -> Result<Program, ProviderError> {
    let project = source::project_file(dir).ok_or_else(|| {
        ProviderError::InvalidConfig(format!("{}: no Pulumi.yaml, not a Pulumi project", dir.display()))
    })?;
    let runtime = source::project_runtime(&project);
    if target.offline {
        if runtime != "yaml" {
            return Err(ProviderError::InvalidConfig(format!(
                "offline=true reads Pulumi YAML programs only; this project's runtime is '{runtime}'"
            )));
        }
        return source::yaml_program(&project);
    }
    match cli::find_pulumi() {
        Some(bin) => cli::preview(&bin, dir, target),
        None if runtime == "yaml" => {
            let mut p = source::yaml_program(&project)?;
            p.notes.push(
                "the Pulumi CLI was not found, so the YAML program was read directly: values that \
                 come from other resources, invokes or config are unknown, and provider defaults \
                 are not applied"
                    .into(),
            );
            Ok(p)
        }
        None => Err(ProviderError::InvalidConfig(format!(
            "the Pulumi CLI is needed to preview a '{runtime}' program (install it from \
             https://www.pulumi.com/docs/install/, or set KXN_PULUMI_BIN), or pass a \
             `pulumi preview --json` file with --preview-file"
        ))),
    }
}

/// Options of the mapping.
#[derive(Debug, Clone, Default)]
pub struct MapOptions {
    pub account_id: Option<String>,
}

/// The program, as the objects the rule packs read, one payload per cloud.
#[derive(Debug, Clone, Default)]
pub struct Inventory {
    /// Cloud (`aws`, `azure`, `gcp`, `kubernetes`) → `{object: [records]}`.
    pub clouds: BTreeMap<String, Map<String, Value>>,
    /// Resources mapped (some produce no record of their own: a bucket's
    /// versioning resource is read into the bucket's record).
    pub supported: usize,
    /// Resources of a type kxn has no mapping for: `(type token, count)`.
    pub unsupported: BTreeMap<String, usize>,
}

impl Inventory {
    pub fn records(&self) -> usize {
        self.clouds
            .values()
            .flat_map(|objects| objects.values())
            .map(|v| v.as_array().map_or(0, |a| a.len()))
            .sum()
    }
}

/// What every mapper sees: the whole program, to follow links between
/// resources (a bucket and its versioning resource, a role and its policies).
pub(crate) struct Ctx<'a> {
    pub all: &'a [Resource],
    pub opts: &'a MapOptions,
}

/// Where a child resource's link input points.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Link<'a> {
    /// At this resource of the program.
    To(&'a Resource),
    /// At something outside the program (an existing bucket named literally).
    Outside,
    /// Cannot tell before deployment.
    Unresolved,
}

impl<'a> Ctx<'a> {
    fn new(all: &'a [Resource], opts: &'a MapOptions) -> Self {
        Ctx { all, opts }
    }

    pub fn of_type(&self, keys: &[&str]) -> impl Iterator<Item = &'a Resource> + '_ {
        let keys: Vec<String> = keys.iter().map(|k| k.to_string()).collect();
        self.all.iter().filter(move |r| keys.contains(&r.key))
    }

    /// Follow `child.input` to a resource of one of `parent_keys`: through
    /// Pulumi's recorded dependency, else by a literal value equal to one of
    /// the identities `ident` gives for a candidate (its name, mostly).
    pub fn link(
        &self,
        child: &Resource,
        input: &str,
        parent_keys: &[&str],
        ident: impl Fn(&Resource) -> Vec<String>,
    ) -> Link<'a> {
        let candidates: Vec<&Resource> = self.of_type(parent_keys).collect();
        if let Some(urns) = child.deps.get(input) {
            for urn in urns {
                if let Some(p) = candidates.iter().find(|c| c.urn == *urn) {
                    return Link::To(p);
                }
            }
        }
        let inp = child.input(input);
        if let Some(s) = inp.str() {
            if let Some(p) = candidates.iter().find(|c| ident(c).iter().any(|i| i == s)) {
                return Link::To(p);
            }
            return Link::Outside;
        }
        if inp.is_absent() {
            return Link::Outside;
        }
        // Unknown: from something that is not a candidate, or with no recorded
        // dependency at all (a program that does not record them).
        Link::Unresolved
    }

    /// Children of `parent` among resources of `child_keys`, linked through
    /// `input`, and whether some child of that type could not be placed.
    pub fn children(
        &self,
        parent: &Resource,
        child_keys: &[&str],
        input: &str,
        parent_keys: &[&str],
        ident: impl Fn(&Resource) -> Vec<String> + Copy,
    ) -> (Vec<&'a Resource>, bool) {
        let mut mine = Vec::new();
        let mut unresolved = false;
        for child in self.of_type(child_keys) {
            match self.link(child, input, parent_keys, ident) {
                Link::To(p) if p.urn == parent.urn => mine.push(child),
                Link::Unresolved => unresolved = true,
                _ => {}
            }
        }
        (mine, unresolved)
    }
}

/// Map the program onto the objects the rule packs read.
pub fn map_program(program: &Program, opts: &MapOptions) -> Inventory {
    let ctx = Ctx::new(&program.resources, opts);
    let mut inv = Inventory::default();
    for res in &program.resources {
        // The stack itself, providers, components without a cloud resource.
        if res.type_token.starts_with("pulumi:") {
            continue;
        }
        let mapped = aws::map(res, &ctx)
            .map(|r| ("aws", r))
            .or_else(|| azure::map(res, &ctx).map(|r| ("azure", r)))
            .or_else(|| gcp::map(res, &ctx).map(|r| ("gcp", r)))
            .or_else(|| kubernetes::map(res, &ctx).map(|r| ("kubernetes", r)));
        match mapped {
            Some((cloud, records)) => {
                inv.supported += 1;
                let objects = inv.clouds.entry(cloud.to_string()).or_default();
                for (object, record) in records {
                    if let Value::Array(list) =
                        objects.entry(object.to_string()).or_insert_with(|| Value::Array(Vec::new()))
                    {
                        list.push(record);
                    }
                }
            }
            None => *inv.unsupported.entry(res.type_token.clone()).or_default() += 1,
        }
    }
    inv
}

/// The resource types kxn maps, for `--help`, the docs and the tests.
pub fn supported_types() -> Vec<(&'static str, &'static str, &'static [&'static str])> {
    let mut all = Vec::new();
    all.extend(aws::SUPPORTED.iter().map(|(t, o)| ("aws", *t, *o)));
    all.extend(azure::SUPPORTED.iter().map(|(t, o)| ("azure", *t, *o)));
    all.extend(gcp::SUPPORTED.iter().map(|(t, o)| ("gcp", *t, *o)));
    all.extend(kubernetes::SUPPORTED.iter().map(|(t, o)| ("kubernetes", *t, *o)));
    all
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn type_tokens_match_in_every_spelling() {
        assert_eq!(type_key("aws:s3/bucketV2:BucketV2"), "aws:s3:BucketV2");
        assert_eq!(type_key("aws:s3:BucketV2"), "aws:s3:BucketV2");
        assert_eq!(type_key("kubernetes:apps/v1:Deployment"), "kubernetes:apps:Deployment");
        assert_eq!(
            type_key("azure-native:storage/v20230101:StorageAccount"),
            "azure-native:storage:StorageAccount"
        );
    }

    #[test]
    fn uri_forms() {
        let t = Target::from_uri("pulumi://./infra?stack=dev&region=eu-west-3&account_id=123456789012").unwrap();
        assert_eq!(t.path, PathBuf::from("./infra"));
        assert_eq!(t.stack.as_deref(), Some("dev"));
        assert_eq!(t.region.as_deref(), Some("eu-west-3"));
        assert_eq!(t.account_id.as_deref(), Some("123456789012"));
        assert_eq!(Target::from_uri("pulumi:///abs/p").unwrap().path, PathBuf::from("/abs/p"));
        assert_eq!(Target::from_uri("pulumi://").unwrap().path, PathBuf::from("."));
        assert!(Target::from_uri("pulumi://x?nope=1").is_err());
    }

    fn fixture(name: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/pulumi").join(name)
    }

    fn records<'a>(inv: &'a Inventory, cloud: &str, object: &str) -> Vec<&'a Value> {
        inv.clouds[cloud][object].as_array().unwrap().iter().collect()
    }

    fn named<'a>(list: &[&'a Value], name: &str) -> &'a Value {
        list.iter().find(|r| r["_pulumi"]["name"] == name).unwrap_or_else(|| panic!("no record for {name}"))
    }

    /// The settings that live on other resources are read into the record
    /// of the resource they configure, through Pulumi's dependencies.
    #[test]
    fn linked_resources_are_folded_into_their_parent() {
        let program = load(&Target { path: fixture("aws-yaml/preview.json"), ..Default::default() }).unwrap();
        assert_eq!(program.kind, SourceKind::Preview);
        let inv = map_program(&program, &MapOptions::default());
        assert!(inv.unsupported.is_empty(), "{:?}", inv.unsupported);

        let buckets = records(&inv, "aws", "s3_bucket");
        let logs = named(&buckets, "logs-bucket");
        assert_eq!(logs["versioning"][0]["enabled"], true);
        assert_eq!(
            logs["server_side_encryption_configuration"][0]["rule"][0]["apply_server_side_encryption_by_default"][0]["sse_algorithm"],
            "aws:kms"
        );
        let scratch = named(&buckets, "scratch-bucket");
        assert_eq!(scratch["versioning"][0]["enabled"], false);
        assert!(scratch["_pulumi"]["defaults"]["server_side_encryption_configuration"].is_string());

        let groups = records(&inv, "aws", "security_group");
        assert_eq!(named(&groups, "web-sg")["ingress_rules_count"], 2);
        assert_eq!(named(&groups, "bastion-sg")["ingress_rules_count"], 2, "two SecurityGroupRule resources");
        assert_eq!(named(&groups, "main-default-sg")["name"], "default");

        let db = named(&records(&inv, "aws", "rds_instance"), "db-bad");
        assert_eq!(db["storage_encrypted"], false);
        assert_eq!(db["publicly_accessible"], true);
        assert!(db["_unknown"].as_array().unwrap().contains(&Value::String("backup_retention_period".into())));
        assert_eq!(named(&records(&inv, "aws", "vpc"), "main")["enable_flow_logs"], true);
        assert_eq!(named(&records(&inv, "aws", "iam_role"), "ci-role")["has_admin_policy"], true);
        assert_eq!(named(&records(&inv, "aws", "iam_role"), "rds-monitoring")["has_admin_policy"], false);
        let fns = records(&inv, "aws", "lambda_function");
        assert_eq!(named(&fns, "fn-public")["policy_is_public"], true);
        assert_eq!(named(&fns, "fn-private")["policy_is_public"], false);
    }

    /// Without the CLI, a YAML program is read as written: the same
    /// resources, the same links, but no provider defaults or auto-names.
    #[test]
    fn a_yaml_program_reads_without_the_cli() {
        let offline = load(&Target { path: fixture("aws-yaml"), offline: true, ..Default::default() }).unwrap();
        let preview = load(&Target { path: fixture("aws-yaml/preview.json"), ..Default::default() }).unwrap();
        assert_eq!(offline.kind, SourceKind::YamlProgram);
        let names = |p: &Program| {
            let mut n: Vec<String> = p.resources.iter().filter(|r| !r.type_token.starts_with("pulumi:")).map(|r| r.name.clone()).collect();
            n.sort();
            n
        };
        assert_eq!(names(&offline), names(&preview));
        let inv = map_program(&offline, &MapOptions::default());
        let buckets = records(&inv, "aws", "s3_bucket");
        assert_eq!(named(&buckets, "logs-bucket")["versioning"][0]["enabled"], true);
        assert_eq!(named(&records(&inv, "aws", "security_group"), "bastion-sg")["ingress_rules_count"], 2);
        let ssh = records(&inv, "aws", "security_group_rule");
        assert!(ssh.iter().any(|r| r["_pulumi"]["source"].as_str().is_some_and(|s| s.starts_with("Pulumi.yaml:"))));
    }

    #[test]
    fn kubernetes_templates_read_as_pods() {
        let program = load(&Target { path: fixture("k8s-yaml/preview.json"), ..Default::default() }).unwrap();
        let inv = map_program(&program, &MapOptions::default());
        let pods = records(&inv, "kubernetes", "pods");
        let legacy = named(&pods, "legacy");
        assert_eq!(legacy["hostNetwork"], true);
        assert_eq!(legacy["containers"][0]["privileged"], true);
        assert_eq!(legacy["serviceAccountName"], "default");
        assert_eq!(named(&pods, "api")["containers"][0]["readOnlyRootFilesystem"], true);
        assert!(named(&pods, "debug")["_unknown"].as_array().unwrap().contains(&Value::String("namespace".into())));
        assert_eq!(inv.unsupported.get("kubernetes:core/v1:Namespace"), Some(&1));
    }
}
