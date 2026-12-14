//! The attack graph: who can reach whom, and how.
//!
//! Nodes are the internet, principals (users, roles, groups), compute (EC2
//! instances, Lambda functions), data (S3 buckets, secrets, KMS keys) and one
//! synthetic node, the account administrator. Edges say how an attacker moves
//! from one node to the next. [`crate::paths`] walks this graph.

use std::collections::HashMap;

use serde::Serialize;

use crate::inventory::{Bucket, Group, Inventory, ManagedPolicy, Role, User};
use crate::policy::{evaluate, grants_admin, Context, Decision, Effect, PolicyDocument, Statement};

/// What a node is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeKind {
    Internet,
    IamUser,
    IamRole,
    IamGroup,
    Ec2Instance,
    LambdaFunction,
    S3Bucket,
    Secret,
    KmsKey,
    AccountAdmin,
}

impl NodeKind {
    /// Words for text output and titles.
    pub fn label(self) -> &'static str {
        match self {
            NodeKind::Internet => "internet",
            NodeKind::IamUser => "IAM user",
            NodeKind::IamRole => "IAM role",
            NodeKind::IamGroup => "IAM group",
            NodeKind::Ec2Instance => "EC2 instance",
            NodeKind::LambdaFunction => "Lambda function",
            NodeKind::S3Bucket => "S3 bucket",
            NodeKind::Secret => "secret",
            NodeKind::KmsKey => "KMS key",
            NodeKind::AccountAdmin => "account administrator",
        }
    }

    pub fn is_data(self) -> bool {
        matches!(
            self,
            NodeKind::S3Bucket | NodeKind::Secret | NodeKind::KmsKey
        )
    }
}

/// One node. `id` is the ARN for AWS resources.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Node {
    pub id: String,
    pub kind: NodeKind,
    pub name: String,
}

/// How an attacker moves along an edge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum EdgeKind {
    /// internet → instance / function / role.
    ExposedToInternet,
    /// instance → role, through its instance profile.
    HasInstanceProfile,
    /// function → its execution role.
    ExecutionRole,
    /// principal → role it can assume.
    CanAssume,
    /// principal or group → account administrator.
    AdminEquivalent,
    /// principal → administrator, or → an admin principal it can take over,
    /// through an IAM privilege escalation primitive.
    Escalation,
    /// principal → data it can read.
    CanRead,
    /// internet → bucket readable without credentials.
    AnonymousAccess,
}

/// One edge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Edge {
    pub from: String,
    pub to: String,
    pub kind: EdgeKind,
    /// The IAM primitive used, for [`EdgeKind::Escalation`]
    /// (`iam:PassRole + ec2:RunInstances`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub primitive: Option<String>,
    /// Why the edge exists, in words.
    pub detail: String,
    /// A policy condition was assumed to hold (see [`crate::policy`]).
    pub conditional: bool,
}

/// The graph, plus what could not be read while building it.
#[derive(Debug, Clone, Default)]
pub struct Graph {
    pub account_id: String,
    pub nodes: Vec<Node>,
    pub edges: Vec<Edge>,
    pub gaps: Vec<String>,
    index: HashMap<String, usize>,
}

pub const INTERNET: &str = "internet";

impl Graph {
    pub fn admin_id(&self) -> String {
        format!("aws:account:{}:admin", self.account_id)
    }

    pub fn node(&self, id: &str) -> Option<&Node> {
        self.index.get(id).map(|i| &self.nodes[*i])
    }

    pub fn outgoing<'a>(&'a self, id: &'a str) -> impl Iterator<Item = &'a Edge> + 'a {
        self.edges.iter().filter(move |e| e.from == id)
    }

    fn add_node(&mut self, id: String, kind: NodeKind, name: String) {
        if self.index.contains_key(&id) {
            return;
        }
        self.index.insert(id.clone(), self.nodes.len());
        self.nodes.push(Node { id, kind, name });
    }

    fn add_edge(&mut self, edge: Edge) {
        if !self.edges.contains(&edge) {
            self.edges.push(edge);
        }
    }
}

/// A user or role with its effective policies resolved.
struct Principal<'a> {
    id: &'a str,
    name: &'a str,
    kind: NodeKind,
    user: Option<&'a User>,
    role: Option<&'a Role>,
    statements: Vec<Statement>,
    boundary: Option<Vec<Statement>>,
    /// Managed policies attached directly or through a group.
    attached: Vec<&'a str>,
    groups: Vec<&'a Group>,
    admin: Decision,
}

impl Principal<'_> {
    fn ctx(&self) -> Context<'_> {
        Context {
            username: self.user.map(|u| u.name.as_str()),
        }
    }

    fn can(&self, action: &str, resource: &str) -> Decision {
        let s: Vec<&Statement> = self.statements.iter().collect();
        let b: Option<Vec<&Statement>> = self.boundary.as_ref().map(|b| b.iter().collect());
        evaluate(&s, b.as_deref(), action, resource, self.ctx())
    }

    /// Identity policies alone allow it (the boundary aside).
    fn boundary_allows_admin(&self) -> bool {
        match &self.boundary {
            None => true,
            Some(b) => {
                let b: Vec<&Statement> = b.iter().collect();
                grants_admin(&b, None, self.ctx()).allowed()
            }
        }
    }
}

/// The `AdministratorAccess` document, used when the inventory names the
/// policy but does not carry it (some APIs omit AWS-managed policies).
fn administrator_access() -> ManagedPolicy {
    ManagedPolicy {
        name: "AdministratorAccess".into(),
        arn: "arn:aws:iam::aws:policy/AdministratorAccess".into(),
        versions: vec![crate::inventory::PolicyVersion {
            version_id: "v1".into(),
            is_default: true,
            document: serde_json::json!({
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]
            }),
        }],
    }
}

struct Builder<'a> {
    inv: &'a Inventory,
    policies: HashMap<&'a str, &'a ManagedPolicy>,
    fallback_admin: ManagedPolicy,
    gaps: Vec<String>,
}

impl<'a> Builder<'a> {
    fn parse(&mut self, owner: &str, what: &str, doc: &serde_json::Value) -> Vec<Statement> {
        match PolicyDocument::parse(doc) {
            Some(d) => d.statements,
            None => {
                self.gaps.push(format!(
                    "{owner}: {what} is not a readable policy document; ignored"
                ));
                Vec::new()
            }
        }
    }

    fn managed(&mut self, owner: &str, arn: &str) -> Vec<Statement> {
        let policy = match self.policies.get(arn) {
            Some(p) => (*p).clone(),
            None if arn == self.fallback_admin.arn => self.fallback_admin.clone(),
            None => {
                self.gaps.push(format!(
                    "{owner}: attached policy {arn} was not gathered; its permissions are not counted"
                ));
                return Vec::new();
            }
        };
        match policy.default_version() {
            Some(v) => self.parse(owner, &format!("default version of {arn}"), &v.document),
            None => {
                self.gaps
                    .push(format!("{owner}: {arn} has no default version; ignored"));
                Vec::new()
            }
        }
    }

    fn group_statements(&mut self, g: &'a Group) -> Vec<Statement> {
        let mut out = Vec::new();
        for p in &g.inline_policies {
            out.extend(self.parse(&g.arn, &format!("inline policy {}", p.name), &p.document));
        }
        for arn in &g.attached_policies {
            out.extend(self.managed(&g.arn, arn));
        }
        out
    }

    fn boundary(&mut self, owner: &str, arn: &Option<String>) -> Option<Vec<Statement>> {
        arn.as_ref().map(|a| self.managed(owner, a))
    }

    fn user(&mut self, u: &'a User) -> Principal<'a> {
        let mut statements = Vec::new();
        let mut attached: Vec<&'a str> = Vec::new();
        for p in &u.inline_policies {
            statements.extend(self.parse(
                &u.arn,
                &format!("inline policy {}", p.name),
                &p.document,
            ));
        }
        for arn in &u.attached_policies {
            statements.extend(self.managed(&u.arn, arn));
            attached.push(arn);
        }
        let mut groups = Vec::new();
        for name in &u.groups {
            match self.inv.groups.iter().find(|g| &g.name == name) {
                Some(g) => {
                    statements.extend(self.group_statements(g));
                    attached.extend(g.attached_policies.iter().map(String::as_str));
                    groups.push(g);
                }
                None => self.gaps.push(format!(
                    "{}: group {name} was not gathered; its permissions are not counted",
                    u.arn
                )),
            }
        }
        let boundary = self.boundary(&u.arn, &u.permissions_boundary);
        finish(Principal {
            id: &u.arn,
            name: &u.name,
            kind: NodeKind::IamUser,
            user: Some(u),
            role: None,
            statements,
            boundary,
            attached,
            groups,
            admin: Decision::NotAllowed,
        })
    }

    fn role(&mut self, r: &'a Role) -> Principal<'a> {
        let mut statements = Vec::new();
        let mut attached: Vec<&'a str> = Vec::new();
        for p in &r.inline_policies {
            statements.extend(self.parse(
                &r.arn,
                &format!("inline policy {}", p.name),
                &p.document,
            ));
        }
        for arn in &r.attached_policies {
            statements.extend(self.managed(&r.arn, arn));
            attached.push(arn);
        }
        let boundary = self.boundary(&r.arn, &r.permissions_boundary);
        finish(Principal {
            id: &r.arn,
            name: &r.name,
            kind: NodeKind::IamRole,
            user: None,
            role: Some(r),
            statements,
            boundary,
            attached,
            groups: Vec::new(),
            admin: Decision::NotAllowed,
        })
    }
}

fn finish(mut p: Principal<'_>) -> Principal<'_> {
    let s: Vec<&Statement> = p.statements.iter().collect();
    let b: Option<Vec<&Statement>> = p.boundary.as_ref().map(|b| b.iter().collect());
    p.admin = grants_admin(&s, b.as_deref(), p.ctx());
    p
}

/// A role's trust policy, parsed.
struct Trust {
    statements: Vec<Statement>,
}

impl Trust {
    /// How (and whether) the trust policy lets `who` call `sts:AssumeRole` on
    /// `role_arn`: `Some((names_directly, conditional))`.
    fn admits(&self, role_arn: &str, who: &str, account: &str) -> Option<(bool, bool)> {
        let root = format!("arn:aws:iam::{account}:root");
        let mut found: Option<(bool, bool)> = None;
        for s in &self.statements {
            if s.not_principal || !s.covers("sts:AssumeRole", role_arn, Context::default()) {
                continue;
            }
            let Some(p) = &s.principals else { continue };
            let direct = p.aws.iter().any(|a| a == who);
            let account_wide = p.everyone || p.aws.iter().any(|a| a == &root || a == account);
            if !direct && !account_wide {
                continue;
            }
            match s.effect {
                Effect::Deny if !s.conditional => return None,
                Effect::Deny => {}
                Effect::Allow => {
                    let candidate = (direct, s.conditional);
                    found = Some(match found {
                        // Prefer the unconditional, direct grant.
                        Some(prev) if (prev.1 && !candidate.1) || (!prev.0 && candidate.0) => {
                            candidate
                        }
                        Some(prev) => prev,
                        None => candidate,
                    });
                }
            }
        }
        found
    }

    /// Services the role trusts: `(service, conditional)`.
    fn services(&self) -> Vec<(String, bool)> {
        let mut out: Vec<(String, bool)> = Vec::new();
        for s in &self.statements {
            if s.effect != Effect::Allow {
                continue;
            }
            if let Some(p) = &s.principals {
                for svc in &p.service {
                    if !out.iter().any(|(x, c)| x == svc && !c) {
                        out.push((svc.clone(), s.conditional));
                    }
                }
            }
        }
        out
    }

    /// `Principal: "*"` with no condition and no deny: anyone with an AWS
    /// account can assume the role. A conditional public trust (for example
    /// `aws:PrincipalOrgID`) is not treated as public.
    fn is_public(&self, role_arn: &str) -> bool {
        let covers = |s: &&Statement| {
            s.covers("sts:AssumeRole", role_arn, Context::default())
                && s.principals.as_ref().is_some_and(|p| p.everyone)
        };
        let allowed = self
            .statements
            .iter()
            .filter(covers)
            .any(|s| s.effect == Effect::Allow && !s.conditional);
        let denied = self
            .statements
            .iter()
            .filter(covers)
            .any(|s| s.effect == Effect::Deny);
        allowed && !denied
    }
}

/// An escalation primitive found for one principal.
struct Escalation {
    primitive: String,
    /// The node the primitive lands on: the admin node, or the admin
    /// principal / group the attacker takes over.
    target: String,
    detail: String,
    decision: Decision,
}

const ALL_USERS: &str = "http://acs.amazonaws.com/groups/global/AllUsers";
const AUTHENTICATED_USERS: &str = "http://acs.amazonaws.com/groups/global/AuthenticatedUsers";

/// Why a bucket is readable without credentials of this account, if it is.
pub(crate) fn anonymous_access(
    bucket: &Bucket,
    account: Option<&crate::inventory::PublicAccessBlock>,
) -> Option<(String, bool)> {
    let restrict_policy = bucket
        .public_access_block
        .is_some_and(|b| b.restrict_public_buckets)
        || account.is_some_and(|b| b.restrict_public_buckets);
    let ignore_acls = bucket
        .public_access_block
        .is_some_and(|b| b.ignore_public_acls)
        || account.is_some_and(|b| b.ignore_public_acls);

    let arn = bucket.arn();
    let objects = format!("{arn}/*");
    if !restrict_policy {
        if let Some(doc) = bucket.policy.as_ref().and_then(PolicyDocument::parse) {
            let public: Vec<&Statement> = doc
                .statements
                .iter()
                .filter(|s| !s.not_principal && s.principals.as_ref().is_some_and(|p| p.everyone))
                .collect();
            let ctx = Context::default();
            for (action, resource) in [
                ("s3:GetObject", objects.as_str()),
                ("s3:ListBucket", arn.as_str()),
            ] {
                // A public statement with a condition (aws:SourceVpce,
                // aws:SourceIp...) is usually what keeps a bucket private:
                // it is not counted as anonymous access.
                // A conditional deny ("aws:SecureTransport": "false") is
                // assumed not to apply, like everywhere else.
                let unconditional: Vec<&Statement> =
                    public.iter().copied().filter(|s| !s.conditional).collect();
                if evaluate(&unconditional, None, action, resource, ctx)
                    == (Decision::Allow { conditional: false })
                {
                    return Some((
                        format!("bucket policy allows {action} to Principal \"*\""),
                        false,
                    ));
                }
            }
        }
    }
    if !ignore_acls {
        for g in &bucket.acl_grants {
            let Some(uri) = g.grantee_uri.as_deref() else {
                continue;
            };
            if (uri == ALL_USERS || uri == AUTHENTICATED_USERS)
                && matches!(g.permission.as_str(), "READ" | "FULL_CONTROL")
            {
                let who = if uri == ALL_USERS {
                    "AllUsers"
                } else {
                    "AuthenticatedUsers"
                };
                return Some((
                    format!("bucket ACL grants {} to {who}", g.permission),
                    false,
                ));
            }
        }
    }
    None
}

/// Build the graph of `inv`.
pub fn build(inv: &Inventory) -> Graph {
    let mut g = Graph {
        account_id: inv.account_id.clone(),
        ..Default::default()
    };
    let mut b = Builder {
        inv,
        policies: inv
            .managed_policies
            .iter()
            .map(|p| (p.arn.as_str(), p))
            .collect(),
        fallback_admin: administrator_access(),
        gaps: Vec::new(),
    };

    let admin_id = g.admin_id();
    g.add_node(INTERNET.into(), NodeKind::Internet, "internet".into());
    g.add_node(
        admin_id.clone(),
        NodeKind::AccountAdmin,
        format!("administrator of account {}", inv.account_id),
    );

    // ── principals ──
    let mut principals: Vec<Principal<'_>> = Vec::new();
    for u in &inv.users {
        principals.push(b.user(u));
    }
    for r in &inv.roles {
        principals.push(b.role(r));
    }
    let mut group_admin: Vec<(&Group, Decision)> = Vec::new();
    for grp in &inv.groups {
        let s = b.group_statements(grp);
        let refs: Vec<&Statement> = s.iter().collect();
        group_admin.push((grp, grants_admin(&refs, None, Context::default())));
        g.add_node(grp.arn.clone(), NodeKind::IamGroup, grp.name.clone());
    }
    for p in &principals {
        g.add_node(p.id.to_string(), p.kind, p.name.to_string());
    }
    let mut trusts: HashMap<&str, Trust> = HashMap::new();
    for r in &inv.roles {
        let statements = b.parse(&r.arn, "trust policy", &r.trust_policy);
        trusts.insert(&r.arn, Trust { statements });
    }

    // admin-equivalent edges
    for p in &principals {
        if p.admin.allowed() {
            g.add_edge(Edge {
                from: p.id.to_string(),
                to: admin_id.clone(),
                kind: EdgeKind::AdminEquivalent,
                primitive: None,
                detail: "its policies allow every action on every resource".into(),
                conditional: p.admin.conditional(),
            });
        }
    }
    for (grp, d) in &group_admin {
        if d.allowed() {
            g.add_edge(Edge {
                from: grp.arn.clone(),
                to: admin_id.clone(),
                kind: EdgeKind::AdminEquivalent,
                primitive: None,
                detail: "its policies allow every action on every resource".into(),
                conditional: d.conditional(),
            });
        }
    }

    // escalation edges, for principals that are not already admin
    for p in principals.iter().filter(|p| !p.admin.allowed()) {
        for esc in escalations(p, &principals, &group_admin, &trusts, inv, &admin_id) {
            g.add_edge(Edge {
                from: p.id.to_string(),
                to: esc.target,
                kind: EdgeKind::Escalation,
                primitive: Some(esc.primitive),
                detail: esc.detail,
                conditional: esc.decision.conditional(),
            });
        }
    }

    // can-assume edges
    for r in &inv.roles {
        let trust = &trusts[r.arn.as_str()];
        for p in &principals {
            if p.id == r.arn {
                continue;
            }
            let Some((direct, cond)) = trust.admits(&r.arn, p.id, &inv.account_id) else {
                continue;
            };
            let identity = p.can("sts:AssumeRole", &r.arn);
            let (ok, conditional, detail) = if direct {
                // Same account and the trust policy names the principal: the
                // identity policy is not needed, only an explicit deny there
                // would stop it.
                let denied = explicitly_denied(p, "sts:AssumeRole", &r.arn);
                (
                    !denied,
                    cond,
                    format!("the trust policy of {} names {} directly", r.name, p.name),
                )
            } else {
                (
                    identity.allowed(),
                    cond || identity.conditional(),
                    format!(
                        "the trust policy of {} trusts the account and {}'s policies allow sts:AssumeRole on it",
                        r.name, p.name
                    ),
                )
            };
            if ok {
                g.add_edge(Edge {
                    from: p.id.to_string(),
                    to: r.arn.clone(),
                    kind: EdgeKind::CanAssume,
                    primitive: None,
                    detail,
                    conditional,
                });
            }
        }
        if trust.is_public(&r.arn) {
            g.add_edge(Edge {
                from: INTERNET.into(),
                to: r.arn.clone(),
                kind: EdgeKind::ExposedToInternet,
                primitive: None,
                detail:
                    "its trust policy lets any AWS principal (\"*\") assume it, with no condition"
                        .into(),
                conditional: false,
            });
        }
    }

    // ── compute ──
    let sgs: HashMap<&str, &crate::inventory::SecurityGroup> = inv
        .security_groups
        .iter()
        .map(|s| (s.id.as_str(), s))
        .collect();
    for i in &inv.instances {
        let id = instance_id(inv, i);
        g.add_node(
            id.clone(),
            NodeKind::Ec2Instance,
            match &i.name {
                Some(n) if !n.is_empty() => format!("{} ({n})", i.id),
                _ => i.id.clone(),
            },
        );
        if let Some(why) = instance_exposure(i, &sgs, &mut b.gaps) {
            g.add_edge(Edge {
                from: INTERNET.into(),
                to: id.clone(),
                kind: EdgeKind::ExposedToInternet,
                primitive: None,
                detail: why,
                conditional: false,
            });
        }
        if let Some(profile) = &i.instance_profile_arn {
            let holders: Vec<&Role> = inv
                .roles
                .iter()
                .filter(|r| r.instance_profiles.iter().any(|p| p == profile))
                .collect();
            if holders.is_empty() {
                b.gaps.push(format!(
                    "{}: instance profile {profile} holds no gathered role",
                    i.id
                ));
            }
            for r in holders {
                // The instance only gets credentials if the role trusts EC2.
                let trusts_ec2 = trusts[r.arn.as_str()]
                    .services()
                    .into_iter()
                    .find(|(s, _)| s == "ec2.amazonaws.com");
                if let Some((_, cond)) = trusts_ec2 {
                    g.add_edge(Edge {
                        from: id.clone(),
                        to: r.arn.clone(),
                        kind: EdgeKind::HasInstanceProfile,
                        primitive: None,
                        detail: format!("instance profile {}", short_name(profile)),
                        conditional: cond,
                    });
                }
            }
        }
    }
    for f in &inv.functions {
        g.add_node(f.arn.clone(), NodeKind::LambdaFunction, f.name.clone());
        if f.url_auth_type.as_deref() == Some("NONE") {
            g.add_edge(Edge {
                from: INTERNET.into(),
                to: f.arn.clone(),
                kind: EdgeKind::ExposedToInternet,
                primitive: None,
                detail: match &f.url {
                    Some(u) => format!("function URL {u} with AuthType NONE"),
                    None => "a function URL with AuthType NONE".into(),
                },
                conditional: false,
            });
        }
        if g.node(&f.role_arn).is_some() {
            g.add_edge(Edge {
                from: f.arn.clone(),
                to: f.role_arn.clone(),
                kind: EdgeKind::ExecutionRole,
                primitive: None,
                detail: "execution role".into(),
                conditional: false,
            });
        } else if !f.role_arn.is_empty() {
            b.gaps.push(format!(
                "{}: execution role {} was not gathered",
                f.name, f.role_arn
            ));
        }
    }

    // ── data ──
    let mut data: Vec<(String, NodeKind, String, &'static str, String)> = Vec::new();
    for bk in &inv.buckets {
        let arn = bk.arn();
        data.push((
            arn.clone(),
            NodeKind::S3Bucket,
            bk.name.clone(),
            "s3:GetObject",
            format!("{arn}/*"),
        ));
    }
    for s in &inv.secrets {
        data.push((
            s.arn.clone(),
            NodeKind::Secret,
            s.name.clone(),
            "secretsmanager:GetSecretValue",
            s.arn.clone(),
        ));
    }
    for k in &inv.kms_keys {
        data.push((
            k.arn.clone(),
            NodeKind::KmsKey,
            k.name.clone(),
            "kms:Decrypt",
            k.arn.clone(),
        ));
    }
    for (id, kind, name, action, resource) in &data {
        g.add_node(id.clone(), *kind, name.clone());
        for p in &principals {
            let d = p.can(action, resource);
            if d.allowed() {
                g.add_edge(Edge {
                    from: p.id.to_string(),
                    to: id.clone(),
                    kind: EdgeKind::CanRead,
                    primitive: None,
                    detail: format!("its policies allow {action} on {resource}"),
                    conditional: d.conditional(),
                });
            }
        }
    }
    for bk in &inv.buckets {
        if let Some((why, conditional)) =
            anonymous_access(bk, inv.account_public_access_block.as_ref())
        {
            g.add_edge(Edge {
                from: INTERNET.into(),
                to: bk.arn(),
                kind: EdgeKind::AnonymousAccess,
                primitive: None,
                detail: why,
                conditional,
            });
        }
    }

    g.gaps = b.gaps;
    g
}

fn explicitly_denied(p: &Principal<'_>, action: &str, resource: &str) -> bool {
    p.statements
        .iter()
        .chain(
            p.boundary
                .iter()
                .flatten()
                .filter(|s| s.effect == Effect::Deny),
        )
        .any(|s| s.effect == Effect::Deny && !s.conditional && s.covers(action, resource, p.ctx()))
}

pub(crate) fn short_name(arn: &str) -> &str {
    arn.rsplit(['/', ':']).next().unwrap_or(arn)
}

fn instance_id(inv: &Inventory, i: &crate::inventory::Instance) -> String {
    if !i.arn.is_empty() {
        return i.arn.clone();
    }
    format!(
        "arn:aws:ec2:{}:{}:instance/{}",
        inv.region, inv.account_id, i.id
    )
}

/// Why `i` is reachable from the internet, if it is: running, with a public
/// address, and a security group open to `0.0.0.0/0` (or `::/0` with an IPv6
/// address). Network ACLs and route tables are not read.
fn instance_exposure(
    i: &crate::inventory::Instance,
    sgs: &HashMap<&str, &crate::inventory::SecurityGroup>,
    gaps: &mut Vec<String>,
) -> Option<String> {
    if i.state != "running" {
        return None;
    }
    let v4 = i.public_ip.as_deref().filter(|ip| !ip.is_empty());
    let v6 = !i.ipv6_addresses.is_empty();
    if v4.is_none() && !v6 {
        return None;
    }
    let mut open: Vec<String> = Vec::new();
    for sg_id in &i.security_groups {
        let Some(sg) = sgs.get(sg_id.as_str()) else {
            gaps.push(format!("{}: security group {sg_id} was not gathered", i.id));
            continue;
        };
        for rule in &sg.ingress {
            let world_v4 = v4.is_some() && rule.ipv4_ranges.iter().any(|c| c == "0.0.0.0/0");
            let world_v6 = v6 && rule.ipv6_ranges.iter().any(|c| c == "::/0");
            if world_v4 || world_v6 {
                let cidr = if world_v4 { "0.0.0.0/0" } else { "::/0" };
                open.push(format!("{} allows {} from {cidr}", sg.id, rule.describe()));
            }
        }
    }
    if open.is_empty() {
        return None;
    }
    let address = match v4 {
        Some(ip) => format!("public IP {ip}"),
        None => format!("IPv6 {}", i.ipv6_addresses[0]),
    };
    Some(format!("{address}; {}", open.join(", ")))
}

/// Service actions that let an attacker run code as a role they pass: the
/// trusted service, what must be allowed, on which resource, and what else
/// the role needs.
struct PassRoleVector {
    service: &'static str,
    actions: &'static [&'static str],
    alternatives: &'static [&'static [&'static str]],
    resource: fn(&Inventory) -> String,
    needs_instance_profile: bool,
}

const PASS_ROLE_VECTORS: &[PassRoleVector] = &[
    PassRoleVector {
        service: "ec2.amazonaws.com",
        actions: &["ec2:RunInstances"],
        alternatives: &[],
        resource: |i| format!("arn:aws:ec2:{}:{}:instance/*", i.region, i.account_id),
        needs_instance_profile: true,
    },
    PassRoleVector {
        service: "lambda.amazonaws.com",
        actions: &["lambda:CreateFunction"],
        alternatives: &[
            &["lambda:InvokeFunction"],
            &["lambda:CreateEventSourceMapping"],
        ],
        resource: |i| format!("arn:aws:lambda:{}:{}:function:*", i.region, i.account_id),
        needs_instance_profile: false,
    },
    PassRoleVector {
        service: "cloudformation.amazonaws.com",
        actions: &["cloudformation:CreateStack"],
        alternatives: &[],
        resource: |i| {
            format!(
                "arn:aws:cloudformation:{}:{}:stack/*",
                i.region, i.account_id
            )
        },
        needs_instance_profile: false,
    },
    PassRoleVector {
        service: "glue.amazonaws.com",
        actions: &[],
        alternatives: &[
            &["glue:CreateDevEndpoint"],
            &["glue:CreateJob", "glue:StartJobRun"],
        ],
        resource: |_| "*".into(),
        needs_instance_profile: false,
    },
    PassRoleVector {
        service: "datapipeline.amazonaws.com",
        actions: &[
            "datapipeline:CreatePipeline",
            "datapipeline:PutPipelineDefinition",
            "datapipeline:ActivatePipeline",
        ],
        alternatives: &[],
        resource: |_| "*".into(),
        needs_instance_profile: false,
    },
];

fn all_of(p: &Principal<'_>, actions: &[&str], resource: &str) -> Decision {
    actions
        .iter()
        .fold(Decision::Allow { conditional: false }, |d, a| {
            d.and(p.can(a, resource))
        })
}

fn escalations(
    p: &Principal<'_>,
    principals: &[Principal<'_>],
    groups: &[(&Group, Decision)],
    trusts: &HashMap<&str, Trust>,
    inv: &Inventory,
    admin_id: &str,
) -> Vec<Escalation> {
    let mut out = Vec::new();

    // Changing one's own permissions only helps up to the permissions
    // boundary, unless the boundary itself can be removed.
    let unbound = if p.boundary_allows_admin() {
        Some((Decision::Allow { conditional: false }, String::new()))
    } else {
        let action = if p.user.is_some() {
            "iam:DeleteUserPermissionsBoundary"
        } else {
            "iam:DeleteRolePermissionsBoundary"
        };
        let d = p.can(action, p.id);
        d.allowed().then(|| (d, format!(" + {action}")))
    };

    if let Some((free, extra)) = &unbound {
        let mut self_mod = |primitive: &str, resource: &str, detail: String| {
            let d = p.can(primitive, resource).and(*free);
            if d.allowed() {
                out.push(Escalation {
                    primitive: format!("{primitive}{extra}"),
                    target: admin_id.to_string(),
                    detail,
                    decision: d,
                });
            }
        };
        // Policies attached to it, which it can rewrite.
        for arn in &p.attached {
            if arn.contains(":iam::aws:policy/") {
                continue;
            }
            self_mod(
                "iam:CreatePolicyVersion",
                arn,
                format!(
                    "can publish a new default version of {}, which is attached to it",
                    short_name(arn)
                ),
            );
        }
        if p.user.is_some() {
            self_mod(
                "iam:AttachUserPolicy",
                p.id,
                "can attach AdministratorAccess to itself".into(),
            );
            self_mod(
                "iam:PutUserPolicy",
                p.id,
                "can write an admin inline policy on itself".into(),
            );
            for g in &p.groups {
                self_mod(
                    "iam:AttachGroupPolicy",
                    &g.arn,
                    format!("can attach AdministratorAccess to its group {}", g.name),
                );
                self_mod(
                    "iam:PutGroupPolicy",
                    &g.arn,
                    format!("can write an admin inline policy on its group {}", g.name),
                );
            }
        } else {
            self_mod(
                "iam:AttachRolePolicy",
                p.id,
                "can attach AdministratorAccess to itself".into(),
            );
            self_mod(
                "iam:PutRolePolicy",
                p.id,
                "can write an admin inline policy on itself".into(),
            );
        }
        // A non-default version that already grants admin.
        for arn in &p.attached {
            let Some(policy) = inv.managed_policies.iter().find(|m| m.arn == *arn) else {
                continue;
            };
            if policy.is_aws_managed() {
                continue;
            }
            let admin_version = policy.versions.iter().filter(|v| !v.is_default).find(|v| {
                PolicyDocument::parse(&v.document).is_some_and(|d| {
                    let s: Vec<&Statement> = d.statements.iter().collect();
                    grants_admin(&s, None, Context::default()).allowed()
                })
            });
            if let Some(v) = admin_version {
                let d = p.can("iam:SetDefaultPolicyVersion", arn).and(*free);
                if d.allowed() {
                    out.push(Escalation {
                        primitive: format!("iam:SetDefaultPolicyVersion{extra}"),
                        target: admin_id.to_string(),
                        detail: format!(
                            "can make version {} of {} the default, and that version grants every action",
                            v.version_id,
                            short_name(arn)
                        ),
                        decision: d,
                    });
                }
            }
        }
        // Joining an admin group.
        if p.user.is_some() {
            for (g, admin) in groups {
                if !admin.allowed() || p.groups.iter().any(|mine| mine.arn == g.arn) {
                    continue;
                }
                let d = p.can("iam:AddUserToGroup", &g.arn).and(*free);
                if d.allowed() {
                    out.push(Escalation {
                        primitive: format!("iam:AddUserToGroup{extra}"),
                        target: g.arn.clone(),
                        detail: format!("can add itself to the admin group {}", g.name),
                        decision: Decision::Allow {
                            conditional: d.conditional() || admin.conditional(),
                        },
                    });
                }
            }
        }
    }

    // Taking over another admin principal: the boundary of the attacker does
    // not matter, it acts as the target.
    for t in principals
        .iter()
        .filter(|t| t.id != p.id && t.admin.allowed())
    {
        if t.user.is_some() {
            for (action, what) in [
                ("iam:CreateAccessKey", "can create an access key for"),
                ("iam:CreateLoginProfile", "can set a console password for"),
                (
                    "iam:UpdateLoginProfile",
                    "can reset the console password of",
                ),
            ] {
                let d = p.can(action, t.id);
                if d.allowed() {
                    out.push(Escalation {
                        primitive: action.into(),
                        target: t.id.to_string(),
                        detail: format!("{what} the admin user {}", t.name),
                        decision: Decision::Allow {
                            conditional: d.conditional() || t.admin.conditional(),
                        },
                    });
                }
            }
        }
        if let Some(role) = t.role {
            let d = p.can("iam:UpdateAssumeRolePolicy", t.id);
            if d.allowed() {
                out.push(Escalation {
                    primitive: "iam:UpdateAssumeRolePolicy".into(),
                    target: t.id.to_string(),
                    detail: format!(
                        "can rewrite the trust policy of the admin role {} to trust itself",
                        t.name
                    ),
                    decision: Decision::Allow {
                        conditional: d.conditional() || t.admin.conditional(),
                    },
                });
            }
            let pass = p.can("iam:PassRole", t.id);
            if !pass.allowed() {
                continue;
            }
            for (service, trust_cond) in trusts[role.arn.as_str()].services() {
                for v in PASS_ROLE_VECTORS.iter().filter(|v| v.service == service) {
                    if v.needs_instance_profile && role.instance_profiles.is_empty() {
                        continue;
                    }
                    let resource = (v.resource)(inv);
                    let base = all_of(p, v.actions, &resource);
                    let chosen = if v.alternatives.is_empty() {
                        base.allowed().then(|| (base, v.actions.to_vec()))
                    } else {
                        v.alternatives.iter().find_map(|alt| {
                            let d = base.and(all_of(p, alt, &resource));
                            d.allowed().then(|| {
                                let mut acts = v.actions.to_vec();
                                acts.extend_from_slice(alt);
                                (d, acts)
                            })
                        })
                    };
                    let Some((d, acts)) = chosen else { continue };
                    let d = d.and(pass);
                    out.push(Escalation {
                        primitive: format!("iam:PassRole + {}", acts.join(" + ")),
                        target: t.id.to_string(),
                        detail: format!(
                            "can pass the admin role {} to {} and run code as it",
                            t.name, service
                        ),
                        decision: Decision::Allow {
                            conditional: d.conditional() || trust_cond || t.admin.conditional(),
                        },
                    });
                }
            }
        }
    }
    out
}
