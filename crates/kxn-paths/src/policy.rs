//! IAM policy documents and their evaluation.
//!
//! This is a deliberately small evaluator: enough of the IAM evaluation logic
//! to answer "can this principal perform this action on this resource?" for the
//! questions attack path analysis asks. What it does:
//!
//! * `Action` and `NotAction`, `Resource` and `NotResource`, with the `*` and
//!   `?` wildcards. Actions match case-insensitively, resources case-sensitively,
//!   as IAM does.
//! * An explicit `Deny` wins over any `Allow`.
//! * A permissions boundary, when present, must also allow the action.
//! * `${aws:username}` in a resource is replaced with the user's name; any
//!   other policy variable makes the pattern match nothing.
//!
//! What it does not do, and how that is handled:
//!
//! * **Conditions are not evaluated.** An `Allow` with a `Condition` is
//!   assumed to apply and the answer is marked [`Decision::Allow`] with
//!   `conditional: true`; a `Deny` with a `Condition` is assumed **not** to
//!   apply (it would otherwise hide every path behind an `aws:SourceIp`
//!   guard) and also marks the answer conditional. Callers carry the flag into
//!   the path so a reader knows a condition may break it.
//! * Service control policies, resource control policies and session policies
//!   are not known here, so a path an SCP blocks is still reported.

use serde_json::Value;

/// `Allow` or `Deny`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect {
    Allow,
    Deny,
}

/// A list of patterns, or its complement (`NotAction`, `NotResource`).
#[derive(Debug, Clone, PartialEq)]
pub enum Patterns {
    /// `Action` / `Resource`: matches when one pattern matches.
    Any(Vec<String>),
    /// `NotAction` / `NotResource`: matches when no pattern matches.
    Not(Vec<String>),
}

/// The `Principal` element of a resource-based policy (trust policies here).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Principals {
    /// `"Principal": "*"` or `{"AWS": "*"}`: everyone, in every account.
    pub everyone: bool,
    /// `AWS` entries other than `*`: ARNs or bare account ids.
    pub aws: Vec<String>,
    /// `Service` entries (`ec2.amazonaws.com`).
    pub service: Vec<String>,
    /// `Federated` entries. Kept for display; not followed.
    pub federated: Vec<String>,
}

/// One statement of a policy document.
#[derive(Debug, Clone, PartialEq)]
pub struct Statement {
    pub sid: Option<String>,
    pub effect: Effect,
    pub actions: Patterns,
    /// `None` when the statement has no `Resource` / `NotResource` (trust
    /// policies): it applies to the resource the policy is attached to.
    pub resources: Option<Patterns>,
    /// `None` for identity policies. `NotPrincipal` is not supported: such a
    /// statement is parsed with `not_principal: true` and never matches.
    pub principals: Option<Principals>,
    pub not_principal: bool,
    /// The statement carries a `Condition` block.
    pub conditional: bool,
}

/// A parsed policy document.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct PolicyDocument {
    pub statements: Vec<Statement>,
}

/// The answer to one "is this allowed?" question.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// Allowed. `conditional` when a `Condition` was involved, either on the
    /// allowing statement or on a deny statement assumed not to apply.
    Allow { conditional: bool },
    /// Not allowed: an explicit deny, or no statement allows it.
    NotAllowed,
}

impl Decision {
    pub fn allowed(self) -> bool {
        matches!(self, Decision::Allow { .. })
    }

    pub fn conditional(self) -> bool {
        matches!(self, Decision::Allow { conditional: true })
    }

    /// Both must allow (a boundary and an identity policy, two actions a
    /// primitive needs together).
    pub fn and(self, other: Decision) -> Decision {
        match (self, other) {
            (Decision::Allow { conditional: a }, Decision::Allow { conditional: b }) => {
                Decision::Allow {
                    conditional: a || b,
                }
            }
            _ => Decision::NotAllowed,
        }
    }
}

fn strings(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::String(s)) => vec![s.clone()],
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(|i| i.as_str().map(String::from))
            .collect(),
        _ => Vec::new(),
    }
}

fn patterns(stmt: &Value, positive: &str, negative: &str) -> Option<Patterns> {
    if let Some(v) = stmt.get(positive) {
        return Some(Patterns::Any(strings(Some(v))));
    }
    stmt.get(negative).map(|v| Patterns::Not(strings(Some(v))))
}

fn principals(v: &Value) -> Principals {
    match v {
        Value::String(s) if s == "*" => Principals {
            everyone: true,
            ..Default::default()
        },
        Value::Object(map) => {
            let aws = strings(map.get("AWS"));
            Principals {
                everyone: aws.iter().any(|a| a == "*"),
                aws: aws.into_iter().filter(|a| a != "*").collect(),
                service: strings(map.get("Service")),
                federated: strings(map.get("Federated")),
            }
        }
        _ => Principals::default(),
    }
}

impl PolicyDocument {
    /// Parse a policy document given as JSON, or as the string IAM returns
    /// (already URL-decoded). A document that is not a policy yields `None`.
    pub fn parse(doc: &Value) -> Option<PolicyDocument> {
        let doc = match doc {
            Value::String(s) => serde_json::from_str::<Value>(s).ok()?,
            other => other.clone(),
        };
        let raw = match doc.get("Statement")? {
            Value::Array(items) => items.clone(),
            single @ Value::Object(_) => vec![single.clone()],
            _ => return None,
        };
        let mut statements = Vec::with_capacity(raw.len());
        for s in &raw {
            let effect = match s.get("Effect").and_then(|e| e.as_str()) {
                Some("Allow") => Effect::Allow,
                Some("Deny") => Effect::Deny,
                _ => continue,
            };
            let Some(actions) = patterns(s, "Action", "NotAction") else {
                continue;
            };
            statements.push(Statement {
                sid: s.get("Sid").and_then(|v| v.as_str()).map(String::from),
                effect,
                actions,
                resources: patterns(s, "Resource", "NotResource"),
                principals: s.get("Principal").map(principals),
                not_principal: s.get("NotPrincipal").is_some(),
                conditional: s
                    .get("Condition")
                    .is_some_and(|c| c.as_object().is_some_and(|m| !m.is_empty())),
            });
        }
        Some(PolicyDocument { statements })
    }
}

/// `*` (any run of characters) and `?` (one character) glob match.
pub fn glob_match(pattern: &str, text: &str, case_insensitive: bool) -> bool {
    let (p, t): (Vec<char>, Vec<char>) = if case_insensitive {
        (
            pattern.to_lowercase().chars().collect(),
            text.to_lowercase().chars().collect(),
        )
    } else {
        (pattern.chars().collect(), text.chars().collect())
    };
    // Iterative matcher with single-star backtracking: linear in practice.
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star, mut mark) = (None::<usize>, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ti;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Who is asking, for policy variables.
#[derive(Debug, Clone, Copy, Default)]
pub struct Context<'a> {
    /// The user's name, for `${aws:username}`. `None` for roles.
    pub username: Option<&'a str>,
}

fn resolve_variables(pattern: &str, ctx: Context<'_>) -> Option<String> {
    if !pattern.contains("${") {
        return Some(pattern.to_string());
    }
    let mut out = pattern.to_string();
    if let Some(user) = ctx.username {
        out = out.replace("${aws:username}", user);
    }
    // Literal escapes IAM defines.
    out = out
        .replace("${*}", "\u{1}")
        .replace("${?}", "\u{2}")
        .replace("${$}", "$");
    if out.contains("${") {
        // A variable we cannot resolve: the pattern matches nothing rather
        // than everything.
        return None;
    }
    Some(out)
}

fn matches_patterns(p: &Patterns, value: &str, actions: bool, ctx: Context<'_>) -> bool {
    let hit = |list: &Vec<String>| {
        list.iter().any(|pat| {
            if actions {
                glob_match(pat, value, true)
            } else {
                match resolve_variables(pat, ctx) {
                    Some(resolved) if resolved.contains(['\u{1}', '\u{2}']) => {
                        // `${*}` / `${?}`: a literal star or question mark.
                        resolved.replace('\u{1}', "*").replace('\u{2}', "?") == value
                    }
                    Some(resolved) => glob_match(&resolved, value, false),
                    None => false,
                }
            }
        })
    };
    match p {
        Patterns::Any(list) => hit(list),
        Patterns::Not(list) => !hit(list),
    }
}

impl Statement {
    /// Does this statement cover `action` on `resource`? Principals are not
    /// looked at (see [`Statement::names_principal`]).
    pub fn covers(&self, action: &str, resource: &str, ctx: Context<'_>) -> bool {
        if !matches_patterns(&self.actions, action, true, ctx) {
            return false;
        }
        match &self.resources {
            Some(r) => matches_patterns(r, resource, false, ctx),
            None => true,
        }
    }
}

/// Evaluate `action` on `resource` against identity statements, optionally
/// capped by a permissions boundary.
pub fn evaluate(
    statements: &[&Statement],
    boundary: Option<&[&Statement]>,
    action: &str,
    resource: &str,
    ctx: Context<'_>,
) -> Decision {
    let identity = evaluate_one(statements, action, resource, ctx);
    match boundary {
        Some(b) => identity.and(evaluate_one(b, action, resource, ctx)),
        None => identity,
    }
}

fn evaluate_one(
    statements: &[&Statement],
    action: &str,
    resource: &str,
    ctx: Context<'_>,
) -> Decision {
    let mut allow: Option<bool> = None; // Some(conditional)
    let mut soft_deny = false;
    for s in statements {
        if !s.covers(action, resource, ctx) {
            continue;
        }
        match s.effect {
            Effect::Deny if !s.conditional => return Decision::NotAllowed,
            Effect::Deny => soft_deny = true,
            Effect::Allow => {
                allow = Some(match allow {
                    // One unconditional allow is enough.
                    Some(prev) => prev && s.conditional,
                    None => s.conditional,
                })
            }
        }
    }
    match allow {
        Some(conditional) => Decision::Allow {
            conditional: conditional || soft_deny,
        },
        None => Decision::NotAllowed,
    }
}

/// Actions an administrator can perform. A principal is treated as
/// admin-equivalent only when **every** one of them is allowed on `*`. The
/// first, made-up action is only matched by `"Action": "*"` (or a `NotAction`
/// that leaves it in), which is what tells `AdministratorAccess` apart from a
/// long list of service wildcards.
pub const ADMIN_PROBE_ACTIONS: &[&str] = &[
    "kxnprobe:AnyActionOfAnyService",
    "iam:CreateUser",
    "iam:AttachRolePolicy",
    "iam:PutUserPolicy",
    "iam:PassRole",
    "sts:AssumeRole",
    "ec2:RunInstances",
    "s3:GetObject",
    "kms:Decrypt",
    "secretsmanager:GetSecretValue",
    "organizations:ListAccounts",
];

/// Is `action` on every resource allowed for each admin probe action?
pub fn grants_admin(
    statements: &[&Statement],
    boundary: Option<&[&Statement]>,
    ctx: Context<'_>,
) -> Decision {
    let mut d = Decision::Allow { conditional: false };
    for action in ADMIN_PROBE_ACTIONS {
        d = d.and(evaluate(statements, boundary, action, "*", ctx));
        if !d.allowed() {
            return d;
        }
    }
    d
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn doc(v: Value) -> PolicyDocument {
        PolicyDocument::parse(&v).expect("policy")
    }

    fn eval(d: &PolicyDocument, action: &str, resource: &str) -> Decision {
        let s: Vec<&Statement> = d.statements.iter().collect();
        evaluate(&s, None, action, resource, Context::default())
    }

    #[test]
    fn glob_matches_stars_and_question_marks() {
        assert!(glob_match("*", "", false));
        assert!(glob_match("*", "anything", false));
        assert!(glob_match("iam:*", "iam:PassRole", false));
        assert!(glob_match("iam:Pass*", "iam:PassRole", false));
        assert!(glob_match("iam:*Role*", "iam:AttachRolePolicy", false));
        assert!(glob_match("s3:Get?bject", "s3:GetObject", false));
        assert!(!glob_match("iam:Get*", "iam:PassRole", false));
        assert!(!glob_match("iam:PassRole", "iam:PassRoles", false));
        assert!(glob_match("IAM:passrole", "iam:PassRole", true));
        assert!(!glob_match(
            "arn:aws:s3:::Bucket",
            "arn:aws:s3:::bucket",
            false
        ));
        assert!(glob_match("a*b*c", "aXXbYYc", false));
        assert!(!glob_match("a*b*c", "aXXbYY", false));
    }

    #[test]
    fn parses_string_documents_single_statements_and_scalars() {
        let d = PolicyDocument::parse(&json!(
            r#"{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::b/*"}}"#
        ))
        .unwrap();
        assert_eq!(d.statements.len(), 1);
        assert_eq!(
            d.statements[0].actions,
            Patterns::Any(vec!["s3:GetObject".into()])
        );
        assert!(PolicyDocument::parse(&json!({"Version": "2012-10-17"})).is_none());
        assert!(PolicyDocument::parse(&json!("not json")).is_none());
    }

    #[test]
    fn actions_are_case_insensitive_resources_are_not() {
        let d = doc(
            json!({"Statement": [{"Effect": "Allow", "Action": "S3:getobject",
                           "Resource": "arn:aws:s3:::Data/*"}]}),
        );
        assert!(eval(&d, "s3:GetObject", "arn:aws:s3:::Data/x").allowed());
        assert!(!eval(&d, "s3:GetObject", "arn:aws:s3:::data/x").allowed());
    }

    #[test]
    fn explicit_deny_wins_over_allow() {
        let d = doc(json!({"Statement": [
            {"Effect": "Allow", "Action": "*", "Resource": "*"},
            {"Effect": "Deny", "Action": "iam:*", "Resource": "*"}
        ]}));
        assert!(eval(&d, "s3:GetObject", "arn:aws:s3:::b/*").allowed());
        assert_eq!(
            eval(&d, "iam:PassRole", "arn:aws:iam::1:role/r"),
            Decision::NotAllowed
        );
    }

    #[test]
    fn not_action_and_not_resource_are_complements() {
        let d = doc(json!({"Statement": [
            {"Effect": "Allow", "NotAction": ["iam:*", "organizations:*"], "Resource": "*"},
            {"Effect": "Allow", "Action": "s3:DeleteObject", "NotResource": "arn:aws:s3:::keep/*"}
        ]}));
        assert!(eval(&d, "ec2:RunInstances", "*").allowed());
        assert!(!eval(&d, "iam:CreateUser", "*").allowed());
        // PowerUserAccess-like: not admin, because IAM is excluded.
        let s: Vec<&Statement> = d.statements.iter().collect();
        assert!(!grants_admin(&s, None, Context::default()).allowed());

        let only_delete = doc(json!({"Statement": [
            {"Effect": "Allow", "Action": "s3:DeleteObject", "NotResource": "arn:aws:s3:::keep/*"}
        ]}));
        assert!(eval(&only_delete, "s3:DeleteObject", "arn:aws:s3:::other/x").allowed());
        assert!(!eval(&only_delete, "s3:DeleteObject", "arn:aws:s3:::keep/x").allowed());
    }

    #[test]
    fn a_deny_with_not_action_denies_everything_else() {
        // The classic "deny everything except MFA setup until MFA is on".
        let d = doc(json!({"Statement": [
            {"Effect": "Allow", "Action": "*", "Resource": "*"},
            {"Effect": "Deny", "NotAction": "iam:ChangePassword", "Resource": "*"}
        ]}));
        assert!(!eval(&d, "s3:GetObject", "*").allowed());
        assert!(eval(&d, "iam:ChangePassword", "*").allowed());
    }

    #[test]
    fn conditions_are_assumed_on_allow_and_off_on_deny_and_flagged() {
        let d = doc(json!({"Statement": [
            {"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*",
             "Condition": {"StringEquals": {"iam:PassedToService": "ec2.amazonaws.com"}}}
        ]}));
        assert_eq!(
            eval(&d, "iam:PassRole", "arn:aws:iam::1:role/r"),
            Decision::Allow { conditional: true }
        );

        let guarded = doc(json!({"Statement": [
            {"Effect": "Allow", "Action": "*", "Resource": "*"},
            {"Effect": "Deny", "Action": "*", "Resource": "*",
             "Condition": {"NotIpAddress": {"aws:SourceIp": "10.0.0.0/8"}}}
        ]}));
        assert_eq!(
            eval(&guarded, "s3:GetObject", "*"),
            Decision::Allow { conditional: true }
        );

        // One unconditional allow makes the answer unconditional.
        let both = doc(json!({"Statement": [
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*",
             "Condition": {"Bool": {"aws:SecureTransport": "true"}}},
            {"Effect": "Allow", "Action": "s3:*", "Resource": "*"}
        ]}));
        assert_eq!(
            eval(&both, "s3:GetObject", "x"),
            Decision::Allow { conditional: false }
        );
    }

    #[test]
    fn the_boundary_caps_the_identity_policy() {
        let admin =
            doc(json!({"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}));
        let boundary =
            doc(json!({"Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}]}));
        let s: Vec<&Statement> = admin.statements.iter().collect();
        let b: Vec<&Statement> = boundary.statements.iter().collect();
        let ctx = Context::default();
        assert!(evaluate(&s, Some(&b), "s3:GetObject", "x", ctx).allowed());
        assert!(!evaluate(&s, Some(&b), "iam:CreateUser", "*", ctx).allowed());
        assert!(grants_admin(&s, None, ctx).allowed());
        assert!(!grants_admin(&s, Some(&b), ctx).allowed());
    }

    #[test]
    fn admin_needs_a_true_wildcard_not_a_long_list() {
        let many = doc(json!({"Statement": [{"Effect": "Allow",
            "Action": ["iam:*", "sts:*", "ec2:*", "s3:*", "kms:*", "secretsmanager:*", "organizations:*"],
            "Resource": "*"}]}));
        let s: Vec<&Statement> = many.statements.iter().collect();
        assert!(!grants_admin(&s, None, Context::default()).allowed());

        let star = doc(json!({"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}));
        let s: Vec<&Statement> = star.statements.iter().collect();
        assert!(grants_admin(&s, None, Context::default()).allowed());

        // `*` on a single bucket is not admin.
        let scoped = doc(json!({"Statement": [{"Effect": "Allow", "Action": "*",
            "Resource": "arn:aws:s3:::b/*"}]}));
        let s: Vec<&Statement> = scoped.statements.iter().collect();
        assert!(!grants_admin(&s, None, Context::default()).allowed());
    }

    #[test]
    fn username_variable_is_resolved_and_others_match_nothing() {
        let d = doc(json!({"Statement": [
            {"Effect": "Allow", "Action": "iam:CreateAccessKey",
             "Resource": "arn:aws:iam::1:user/${aws:username}"},
            {"Effect": "Allow", "Action": "iam:PassRole",
             "Resource": "arn:aws:iam::1:role/${aws:PrincipalTag/team}-*"}
        ]}));
        let s: Vec<&Statement> = d.statements.iter().collect();
        let alice = Context {
            username: Some("alice"),
        };
        assert!(evaluate(
            &s,
            None,
            "iam:CreateAccessKey",
            "arn:aws:iam::1:user/alice",
            alice
        )
        .allowed());
        assert!(!evaluate(
            &s,
            None,
            "iam:CreateAccessKey",
            "arn:aws:iam::1:user/bob",
            alice
        )
        .allowed());
        assert!(!evaluate(
            &s,
            None,
            "iam:PassRole",
            "arn:aws:iam::1:role/x-admin",
            alice
        )
        .allowed());
    }

    #[test]
    fn trust_policy_principals_are_parsed() {
        let d = doc(json!({"Statement": [
            {"Effect": "Allow", "Principal": {"Service": ["ec2.amazonaws.com"]}, "Action": "sts:AssumeRole"},
            {"Effect": "Allow", "Principal": {"AWS": ["arn:aws:iam::1:user/a", "*"]}, "Action": "sts:AssumeRole"},
            {"Effect": "Allow", "Principal": "*", "Action": "sts:AssumeRole"}
        ]}));
        let p0 = d.statements[0].principals.as_ref().unwrap();
        assert_eq!(p0.service, vec!["ec2.amazonaws.com"]);
        assert!(!p0.everyone);
        let p1 = d.statements[1].principals.as_ref().unwrap();
        assert!(p1.everyone);
        assert_eq!(p1.aws, vec!["arn:aws:iam::1:user/a"]);
        assert!(d.statements[2].principals.as_ref().unwrap().everyone);
        // No Resource in a trust policy: the statement covers its role.
        assert!(d.statements[0].covers(
            "sts:AssumeRole",
            "arn:aws:iam::1:role/r",
            Context::default()
        ));
    }

    #[test]
    fn statements_without_an_effect_or_action_are_skipped() {
        let d = doc(json!({"Statement": [
            {"Effect": "Maybe", "Action": "*", "Resource": "*"},
            {"Effect": "Allow", "Resource": "*"},
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}
        ]}));
        assert_eq!(d.statements.len(), 1);
    }
}
