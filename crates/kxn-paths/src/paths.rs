//! Walk the graph and keep the paths that end in an outcome.

use std::collections::{HashMap, HashSet, VecDeque};

use serde::Serialize;

use crate::graph::{Edge, EdgeKind, Graph, Node, NodeKind, INTERNET};

/// What an attacker gains at the end of a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Outcome {
    /// The internet reaches a workload (or a role) whose credentials are
    /// administrator, directly or through role chaining or an escalation.
    PublicExposureToAdmin,
    /// A principal can make itself administrator through an IAM primitive.
    PrivilegeEscalation,
    /// Data readable anonymously, or by a workload the internet reaches.
    PublicData,
}

impl Outcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Outcome::PublicExposureToAdmin => "PUBLIC_EXPOSURE_TO_ADMIN",
            Outcome::PrivilegeEscalation => "PRIVILEGE_ESCALATION",
            Outcome::PublicData => "PUBLIC_DATA",
        }
    }

    pub const ALL: [Outcome; 3] = [
        Outcome::PublicExposureToAdmin,
        Outcome::PrivilegeEscalation,
        Outcome::PublicData,
    ];
}

/// How bad a path is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Medium,
    High,
    Critical,
}

impl Severity {
    /// The kxn rule level (`1` warning, `2` error, `3` fatal).
    pub fn level(self) -> u8 {
        match self {
            Severity::Critical => 3,
            Severity::High => 2,
            Severity::Medium => 1,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Critical => "critical",
            Severity::High => "high",
            Severity::Medium => "medium",
        }
    }

    fn lowered(self) -> Severity {
        match self {
            Severity::Critical => Severity::High,
            _ => Severity::Medium,
        }
    }
}

/// One attack path: a source, steps, an outcome.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct AttackPath {
    /// Stable across runs for the same path: a hash of the outcome and the
    /// nodes it goes through.
    pub id: String,
    pub outcome: Outcome,
    pub severity: Severity,
    pub level: u8,
    pub title: String,
    pub source: Node,
    pub target: Node,
    pub steps: Vec<Edge>,
    /// Some step relies on a policy condition being satisfied. Severity is
    /// one notch lower.
    pub conditional: bool,
    pub remediation: String,
}

/// Counts per outcome and per severity.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Summary {
    pub paths: usize,
    pub by_outcome: std::collections::BTreeMap<&'static str, usize>,
    pub by_severity: std::collections::BTreeMap<&'static str, usize>,
}

/// FNV-1a, 64 bits: stable, dependency-free, good enough for an id.
fn fnv1a(input: &str) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in input.as_bytes() {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

fn make_path(g: &Graph, outcome: Outcome, steps: Vec<Edge>) -> Option<AttackPath> {
    let first = steps.first()?;
    let last = steps.last()?;
    let source = g.node(&first.from)?.clone();
    let target = g.node(&last.to)?.clone();
    let conditional = steps.iter().any(|s| s.conditional);
    let base = match outcome {
        Outcome::PublicExposureToAdmin => Severity::Critical,
        Outcome::PrivilegeEscalation | Outcome::PublicData => Severity::High,
    };
    let severity = if conditional { base.lowered() } else { base };

    let mut key = outcome.as_str().to_string();
    key.push('|');
    key.push_str(&first.from);
    for s in &steps {
        key.push('|');
        key.push_str(&s.to);
        if let Some(p) = &s.primitive {
            key.push('#');
            key.push_str(p);
        }
    }
    let id = format!("ap-{:016x}", fnv1a(&key));

    // The node the internet first touches (exposure paths) or the escalating
    // principal (escalation paths) names the path.
    let entry = if source.kind == NodeKind::Internet {
        g.node(&first.to)?.clone()
    } else {
        source.clone()
    };
    let title = match outcome {
        Outcome::PublicExposureToAdmin => format!(
            "Internet-exposed {} {} leads to administrator access",
            entry.kind.label(),
            entry.name
        ),
        Outcome::PrivilegeEscalation => format!(
            "{} {} can make itself administrator ({})",
            entry.kind.label(),
            entry.name,
            first.primitive.as_deref().unwrap_or("escalation")
        ),
        Outcome::PublicData if steps.len() == 1 => format!(
            "{} {} is readable by anyone on the internet",
            target.kind.label(),
            target.name
        ),
        Outcome::PublicData => format!(
            "{} {} is readable through internet-exposed {} {}",
            target.kind.label(),
            target.name,
            entry.kind.label(),
            entry.name
        ),
    };
    let remediation = remediation(outcome, &steps, &entry);
    Some(AttackPath {
        id,
        outcome,
        severity,
        level: severity.level(),
        title,
        source,
        target,
        steps,
        conditional,
        remediation,
    })
}

fn remediation(outcome: Outcome, steps: &[Edge], entry: &Node) -> String {
    match outcome {
        Outcome::PublicExposureToAdmin => format!(
            "Break the chain at its cheapest link: stop exposing {} to the internet \
             (security group, public IP, function URL auth), or give it a role scoped to \
             what the workload needs instead of administrator rights.",
            entry.name
        ),
        Outcome::PrivilegeEscalation => {
            let primitive = steps
                .first()
                .and_then(|s| s.primitive.as_deref())
                .unwrap_or("the escalation permission");
            format!(
                "Remove {primitive} from {} or scope it to resources that cannot grant more \
                 rights; for iam:PassRole, list only the roles this principal must pass. A \
                 permissions boundary caps what the principal can give itself.",
                entry.name
            )
        }
        Outcome::PublicData if steps.len() == 1 => {
            "Turn on S3 Block Public Access for the bucket (or the account) and \
             remove the public statement from the bucket policy or the public grant from \
             the ACL."
                .into()
        }
        Outcome::PublicData => format!(
            "Stop exposing {} to the internet, or remove read access to this data from \
             the role it runs as.",
            entry.name
        ),
    }
}

/// Breadth-first walk from `start` over role edges; returns each principal
/// reached with the edges that lead to it (shortest first).
fn reachable_principals(g: &Graph, start: &Edge) -> Vec<(String, Vec<Edge>)> {
    let mut out = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut queue: VecDeque<(String, Vec<Edge>)> = VecDeque::new();
    let Some(entry) = g.node(&start.to) else {
        return out;
    };
    match entry.kind {
        NodeKind::IamRole | NodeKind::IamUser => {
            queue.push_back((entry.id.clone(), vec![start.clone()]));
        }
        NodeKind::Ec2Instance | NodeKind::LambdaFunction => {
            for e in g.outgoing(&entry.id).filter(|e| {
                matches!(
                    e.kind,
                    EdgeKind::HasInstanceProfile | EdgeKind::ExecutionRole
                )
            }) {
                queue.push_back((e.to.clone(), vec![start.clone(), e.clone()]));
            }
        }
        _ => {}
    }
    while let Some((id, path)) = queue.pop_front() {
        if !seen.insert(id.clone()) {
            continue;
        }
        for e in g.outgoing(&id).filter(|e| e.kind == EdgeKind::CanAssume) {
            if !seen.contains(&e.to) {
                let mut next = path.clone();
                next.push(e.clone());
                queue.push_back((e.to.clone(), next));
            }
        }
        out.push((id, path));
    }
    out
}

/// The steps that make `principal` administrator: its admin edge, or its
/// first escalation edge (plus the admin edge of the principal or group it
/// takes over).
fn to_admin(g: &Graph, principal: &str, kind: EdgeKind) -> Option<Vec<Edge>> {
    let admin = g.admin_id();
    let e = g.outgoing(principal).find(|e| e.kind == kind)?;
    let mut steps = vec![e.clone()];
    if e.to != admin {
        let tail = g
            .outgoing(&e.to)
            .find(|t| t.kind == EdgeKind::AdminEquivalent)?;
        steps.push(tail.clone());
    }
    Some(steps)
}

/// Every attack path of `g`.
pub fn find(g: &Graph) -> Vec<AttackPath> {
    let mut paths: Vec<AttackPath> = Vec::new();
    let admin = g.admin_id();

    // Escalations, one path per primitive and target.
    for n in &g.nodes {
        if !matches!(n.kind, NodeKind::IamUser | NodeKind::IamRole) {
            continue;
        }
        for e in g.outgoing(&n.id).filter(|e| e.kind == EdgeKind::Escalation) {
            let mut steps = vec![e.clone()];
            if e.to != admin {
                match g
                    .outgoing(&e.to)
                    .find(|t| t.kind == EdgeKind::AdminEquivalent)
                {
                    Some(t) => steps.push(t.clone()),
                    None => continue,
                }
            }
            paths.extend(make_path(g, Outcome::PrivilegeEscalation, steps));
        }
    }

    // From the internet.
    for start in g.outgoing(INTERNET) {
        if start.kind == EdgeKind::AnonymousAccess {
            paths.extend(make_path(g, Outcome::PublicData, vec![start.clone()]));
            continue;
        }
        if start.kind != EdgeKind::ExposedToInternet {
            continue;
        }
        let reached = reachable_principals(g, start);
        // The shortest way to administrator, admin rights before escalations.
        let via = |kind| {
            reached.iter().find_map(|(p, steps)| {
                to_admin(g, p, kind).map(|tail| {
                    let mut all = steps.clone();
                    all.extend(tail);
                    all
                })
            })
        };
        if let Some(steps) = via(EdgeKind::AdminEquivalent).or_else(|| via(EdgeKind::Escalation)) {
            paths.extend(make_path(g, Outcome::PublicExposureToAdmin, steps));
            // An administrator reads everything; listing each bucket again
            // would only bury the path that matters.
            continue;
        }
        let mut data_done: HashSet<&str> = HashSet::new();
        for (p, steps) in &reached {
            for e in g.outgoing(p).filter(|e| e.kind == EdgeKind::CanRead) {
                if data_done.insert(e.to.as_str()) {
                    let mut all = steps.clone();
                    all.push(e.clone());
                    paths.extend(make_path(g, Outcome::PublicData, all));
                }
            }
        }
    }

    // One path per id, in a stable order: worst first.
    let mut seen: HashMap<String, ()> = HashMap::new();
    paths.retain(|p| seen.insert(p.id.clone(), ()).is_none());
    paths.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then(a.outcome.cmp(&b.outcome))
            .then(a.source.id.cmp(&b.source.id))
            .then(a.target.id.cmp(&b.target.id))
            .then(a.steps.len().cmp(&b.steps.len()))
            .then(a.id.cmp(&b.id))
    });
    paths
}

pub fn summarize(paths: &[AttackPath]) -> Summary {
    let mut s = Summary {
        paths: paths.len(),
        ..Default::default()
    };
    for o in Outcome::ALL {
        s.by_outcome.insert(o.as_str(), 0);
    }
    for sev in [Severity::Critical, Severity::High, Severity::Medium] {
        s.by_severity.insert(sev.as_str(), 0);
    }
    for p in paths {
        *s.by_outcome.entry(p.outcome.as_str()).or_default() += 1;
        *s.by_severity.entry(p.severity.as_str()).or_default() += 1;
    }
    s
}
