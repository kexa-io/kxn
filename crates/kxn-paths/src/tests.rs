//! Scenario tests: small accounts built by hand, analyzed end to end.

use serde_json::{json, Value};

use crate::inventory::*;
use crate::{analyze, rule_resources, AttackPath, EdgeKind, Outcome, Report, Severity};

const ACCT: &str = "111122223333";

fn arn(kind: &str, name: &str) -> String {
    format!("arn:aws:iam::{ACCT}:{kind}/{name}")
}

fn allow(actions: &[&str], resource: &str) -> Value {
    json!({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": actions, "Resource": resource}
    ]})
}

fn admin_doc() -> Value {
    allow(&["*"], "*")
}

fn trust_service(svc: &str) -> Value {
    json!({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": svc}, "Action": "sts:AssumeRole"}
    ]})
}

fn trust_aws(who: &str) -> Value {
    json!({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"AWS": who}, "Action": "sts:AssumeRole"}
    ]})
}

fn user(name: &str, inline: Vec<Value>) -> User {
    User {
        name: name.into(),
        arn: arn("user", name),
        inline_policies: inline
            .into_iter()
            .enumerate()
            .map(|(i, d)| InlinePolicy {
                name: format!("p{i}"),
                document: d,
            })
            .collect(),
        ..Default::default()
    }
}

fn role(name: &str, trust: Value, inline: Vec<Value>) -> Role {
    Role {
        name: name.into(),
        arn: arn("role", name),
        trust_policy: trust,
        inline_policies: inline
            .into_iter()
            .enumerate()
            .map(|(i, d)| InlinePolicy {
                name: format!("p{i}"),
                document: d,
            })
            .collect(),
        ..Default::default()
    }
}

fn with_profile(mut r: Role) -> Role {
    r.instance_profiles = vec![arn("instance-profile", &r.name)];
    r
}

fn managed(name: &str, versions: Vec<(&str, bool, Value)>) -> ManagedPolicy {
    ManagedPolicy {
        name: name.into(),
        arn: arn("policy", name),
        versions: versions
            .into_iter()
            .map(|(v, d, doc)| PolicyVersion {
                version_id: v.into(),
                is_default: d,
                document: doc,
            })
            .collect(),
    }
}

fn open_sg(id: &str) -> SecurityGroup {
    SecurityGroup {
        id: id.into(),
        name: id.into(),
        ingress: vec![IngressRule {
            protocol: "tcp".into(),
            from_port: Some(22),
            to_port: Some(22),
            ipv4_ranges: vec!["0.0.0.0/0".into()],
            ipv6_ranges: vec![],
        }],
    }
}

fn closed_sg(id: &str) -> SecurityGroup {
    SecurityGroup {
        id: id.into(),
        name: id.into(),
        ingress: vec![IngressRule {
            protocol: "tcp".into(),
            from_port: Some(22),
            to_port: Some(22),
            ipv4_ranges: vec!["10.0.0.0/8".into()],
            ipv6_ranges: vec![],
        }],
    }
}

fn instance(id: &str, sg: &str, public_ip: Option<&str>, profile_of: Option<&str>) -> Instance {
    Instance {
        id: id.into(),
        state: "running".into(),
        public_ip: public_ip.map(String::from),
        security_groups: vec![sg.into()],
        instance_profile_arn: profile_of.map(|r| arn("instance-profile", r)),
        ..Default::default()
    }
}

fn inv() -> Inventory {
    Inventory {
        account_id: ACCT.into(),
        region: "us-east-1".into(),
        ..Default::default()
    }
}

fn of(report: &Report, outcome: Outcome) -> Vec<&AttackPath> {
    report
        .paths
        .iter()
        .filter(|p| p.outcome == outcome)
        .collect()
}

fn primitives(report: &Report) -> Vec<String> {
    let mut v: Vec<String> = of(report, Outcome::PrivilegeEscalation)
        .iter()
        .map(|p| p.steps[0].primitive.clone().unwrap())
        .collect();
    v.sort();
    v
}

/// The account the live Moto test builds (docs/attack-paths.md), vulnerable
/// half and safe half.
fn moto_like() -> Inventory {
    let mut i = inv();
    i.roles = vec![
        with_profile(role(
            "admin-ec2",
            trust_service("ec2.amazonaws.com"),
            vec![admin_doc()],
        )),
        with_profile(role(
            "app-readonly",
            trust_service("ec2.amazonaws.com"),
            vec![allow(&["s3:ListAllMyBuckets"], "*")],
        )),
    ];
    i.users = vec![
        user(
            "deployer",
            vec![allow(&["iam:PassRole", "ec2:RunInstances"], "*")],
        ),
        {
            let mut u = user("policy-editor", vec![]);
            u.attached_policies = vec![arn("policy", "editor-policy")];
            u
        },
        // Safe: can pass only the read-only role, and edits a policy that is
        // attached to someone else.
        user(
            "safe-deployer",
            vec![
                allow(&["iam:PassRole"], &arn("role", "app-readonly")),
                allow(&["ec2:RunInstances"], "*"),
            ],
        ),
        user("reader", vec![allow(&["iam:Get*", "iam:List*"], "*")]),
    ];
    i.managed_policies = vec![managed(
        "editor-policy",
        vec![(
            "v1",
            true,
            allow(
                &["iam:CreatePolicyVersion", "iam:GetPolicy"],
                &arn("policy", "editor-policy"),
            ),
        )],
    )];
    i.security_groups = vec![open_sg("sg-open"), closed_sg("sg-private")];
    i.instances = vec![
        instance(
            "i-exposed-admin",
            "sg-open",
            Some("54.0.0.1"),
            Some("admin-ec2"),
        ),
        instance(
            "i-private-admin",
            "sg-private",
            Some("54.0.0.2"),
            Some("admin-ec2"),
        ),
        instance(
            "i-exposed-readonly",
            "sg-open",
            Some("54.0.0.3"),
            Some("app-readonly"),
        ),
    ];
    i
}

#[test]
fn the_moto_scenario_yields_exactly_the_vulnerable_paths() {
    let r = analyze(&moto_like());
    let exposure = of(&r, Outcome::PublicExposureToAdmin);
    assert_eq!(exposure.len(), 1, "{:#?}", r.paths);
    assert_eq!(
        exposure[0].steps[0].to,
        format!("arn:aws:ec2:us-east-1:{ACCT}:instance/i-exposed-admin")
    );
    assert_eq!(exposure[0].severity, Severity::Critical);
    assert_eq!(exposure[0].level, 3);
    let kinds: Vec<EdgeKind> = exposure[0].steps.iter().map(|s| s.kind).collect();
    assert_eq!(
        kinds,
        [
            EdgeKind::ExposedToInternet,
            EdgeKind::HasInstanceProfile,
            EdgeKind::AdminEquivalent
        ]
    );
    assert!(exposure[0].steps[0].detail.contains("54.0.0.1"));
    assert!(exposure[0].steps[0].detail.contains("tcp/22"));

    let esc = of(&r, Outcome::PrivilegeEscalation);
    let mut sources: Vec<&str> = esc.iter().map(|p| p.source.name.as_str()).collect();
    sources.sort();
    assert_eq!(sources, ["deployer", "policy-editor"], "{:#?}", r.paths);
    assert_eq!(
        primitives(&r),
        ["iam:CreatePolicyVersion", "iam:PassRole + ec2:RunInstances"]
    );
    let pass = esc.iter().find(|p| p.source.name == "deployer").unwrap();
    assert_eq!(pass.steps.len(), 2);
    assert_eq!(pass.steps[0].to, arn("role", "admin-ec2"));
    assert_eq!(pass.target.id, format!("aws:account:{ACCT}:admin"));
    assert!(of(&r, Outcome::PublicData).is_empty());
    assert_eq!(r.paths.len(), 3);
    assert!(r.gaps.is_empty(), "{:?}", r.gaps);
}

#[test]
fn the_safe_half_alone_has_no_path() {
    let mut i = moto_like();
    i.users
        .retain(|u| u.name.starts_with("safe") || u.name == "reader");
    i.instances.retain(|x| x.id != "i-exposed-admin");
    let r = analyze(&i);
    assert!(r.paths.is_empty(), "{:#?}", r.paths);
}

#[test]
fn ids_are_stable_and_independent_of_unrelated_resources() {
    let a = analyze(&moto_like());
    let b = analyze(&moto_like());
    let ids = |r: &Report| r.paths.iter().map(|p| p.id.clone()).collect::<Vec<_>>();
    assert_eq!(ids(&a), ids(&b));
    let mut more = moto_like();
    more.users.push(user(
        "zz-unrelated",
        vec![allow(&["s3:ListAllMyBuckets"], "*")],
    ));
    more.buckets.push(Bucket {
        name: "logs".into(),
        region: "us-east-1".into(),
        ..Default::default()
    });
    let mut x = ids(&a);
    let mut y = ids(&analyze(&more));
    x.sort();
    y.sort();
    assert_eq!(x, y);
    assert!(a
        .paths
        .iter()
        .all(|p| p.id.starts_with("ap-") && p.id.len() == 19));
}

#[test]
fn json_report_layout_is_stable() {
    let r = analyze(&moto_like());
    let v = serde_json::to_value(&r).unwrap();
    for key in [
        "schema_version",
        "provider",
        "account_id",
        "region",
        "summary",
        "paths",
        "nodes",
        "edges",
        "limits",
        "gaps",
    ] {
        assert!(v.get(key).is_some(), "missing {key}");
    }
    assert_eq!(v["schema_version"], json!(1));
    assert_eq!(
        v["summary"]["by_outcome"]["PUBLIC_EXPOSURE_TO_ADMIN"],
        json!(1)
    );
    assert_eq!(v["summary"]["by_outcome"]["PRIVILEGE_ESCALATION"], json!(2));
    assert_eq!(v["summary"]["by_outcome"]["PUBLIC_DATA"], json!(0));
    let p = &v["paths"][0];
    for key in [
        "id",
        "outcome",
        "severity",
        "level",
        "title",
        "source",
        "target",
        "steps",
        "conditional",
        "remediation",
    ] {
        assert!(p.get(key).is_some(), "path misses {key}");
    }
    assert_eq!(p["outcome"], json!("PUBLIC_EXPOSURE_TO_ADMIN"));
    assert_eq!(p["severity"], json!("critical"));
    assert_eq!(p["source"]["kind"], json!("internet"));
    assert_eq!(p["steps"][0]["kind"], json!("exposed-to-internet"));
    assert_eq!(p["steps"][1]["kind"], json!("has-instance-profile"));
    assert!(p["steps"][0].get("primitive").is_none());
    assert_eq!(v["paths"][1]["steps"][0]["kind"], json!("escalation"));
}

#[test]
fn rule_resources_carry_what_a_rule_and_an_alert_need() {
    let r = analyze(&moto_like());
    let res = rule_resources(&r);
    assert_eq!(res.len(), 3);
    let first = &res[0];
    assert_eq!(first["outcome"], json!("PUBLIC_EXPOSURE_TO_ADMIN"));
    assert_eq!(first["path_found"], json!(true));
    assert_eq!(
        first["name"],
        json!(format!(
            "internet -> i-exposed-admin -> admin-ec2 -> administrator of account {ACCT}"
        ))
    );
    assert_eq!(first["step_count"], json!(3));
    assert!(first["steps"][0]
        .as_str()
        .unwrap()
        .starts_with("internet --[exposed-to-internet]--> EC2 instance i-exposed-admin"));
    let esc = res
        .iter()
        .find(|x| x["source"] == json!(arn("user", "deployer")))
        .unwrap();
    assert_eq!(
        esc["primitives"],
        json!(["iam:PassRole + ec2:RunInstances"])
    );
}

#[test]
fn text_output_names_every_step() {
    let r = analyze(&moto_like());
    let t = crate::render_text(&r);
    assert!(t.contains("[CRITICAL] PUBLIC_EXPOSURE_TO_ADMIN"));
    assert!(
        t.contains("IAM user deployer --[iam:PassRole + ec2:RunInstances]--> IAM role admin-ec2")
    );
    assert!(t.contains("PRIVILEGE_ESCALATION=2"));
    let empty = crate::render_text(&analyze(&inv()));
    assert!(empty.contains("No attack path found."));
}

// ── escalation primitives, one by one ──

fn escalates(u: User) -> Vec<String> {
    let mut i = inv();
    i.users = vec![u];
    primitives(&analyze(&i))
}

#[test]
fn self_modification_primitives() {
    let me = arn("user", "me");
    assert_eq!(
        escalates(user("me", vec![allow(&["iam:AttachUserPolicy"], &me)])),
        ["iam:AttachUserPolicy"]
    );
    assert_eq!(
        escalates(user("me", vec![allow(&["iam:PutUserPolicy"], "*")])),
        ["iam:PutUserPolicy"]
    );
    // On someone else only: not an escalation of `me`.
    assert!(escalates(user(
        "me",
        vec![allow(&["iam:AttachUserPolicy"], &arn("user", "other"))]
    ))
    .is_empty());
    // ${aws:username} resolves to the caller.
    assert_eq!(
        escalates(user(
            "me",
            vec![allow(
                &["iam:PutUserPolicy"],
                &format!("arn:aws:iam::{ACCT}:user/${{aws:username}}")
            )]
        )),
        ["iam:PutUserPolicy"]
    );

    let mut i = inv();
    i.roles = vec![role(
        "r",
        trust_service("lambda.amazonaws.com"),
        vec![allow(&["iam:AttachRolePolicy", "iam:PutRolePolicy"], "*")],
    )];
    assert_eq!(
        primitives(&analyze(&i)),
        ["iam:AttachRolePolicy", "iam:PutRolePolicy"]
    );
}

#[test]
fn group_primitives_and_joining_an_admin_group() {
    let mut i = inv();
    i.groups = vec![
        Group {
            name: "devs".into(),
            arn: arn("group", "devs"),
            inline_policies: vec![InlinePolicy {
                name: "g".into(),
                document: allow(&["iam:PutGroupPolicy"], &arn("group", "devs")),
            }],
            ..Default::default()
        },
        Group {
            name: "admins".into(),
            arn: arn("group", "admins"),
            attached_policies: vec!["arn:aws:iam::aws:policy/AdministratorAccess".into()],
            ..Default::default()
        },
    ];
    let mut joiner = user(
        "joiner",
        vec![allow(&["iam:AddUserToGroup"], &arn("group", "admins"))],
    );
    joiner.groups = vec![];
    let mut dev = user("dev", vec![]);
    dev.groups = vec!["devs".into()];
    let mut boss = user("boss", vec![]);
    boss.groups = vec!["admins".into()];
    i.users = vec![joiner, dev, boss];
    let r = analyze(&i);
    assert_eq!(primitives(&r), ["iam:AddUserToGroup", "iam:PutGroupPolicy"]);
    let join = of(&r, Outcome::PrivilegeEscalation)
        .into_iter()
        .find(|p| p.source.name == "joiner")
        .unwrap();
    assert_eq!(join.steps[0].to, arn("group", "admins"));
    assert_eq!(join.steps[1].kind, EdgeKind::AdminEquivalent);
    // `boss` is admin through its group (AdministratorAccess resolved
    // without the inventory carrying it): no escalation reported for it.
    assert!(r.paths.iter().all(|p| p.source.name != "boss"));
    assert!(r
        .edges
        .iter()
        .any(|e| e.from == arn("user", "boss") && e.kind == EdgeKind::AdminEquivalent));
}

#[test]
fn policy_version_primitives() {
    let mut i = inv();
    let pol = arn("policy", "mine");
    i.managed_policies = vec![managed(
        "mine",
        vec![
            ("v1", false, admin_doc()),
            ("v2", true, allow(&["iam:SetDefaultPolicyVersion"], &pol)),
        ],
    )];
    let mut u = user("me", vec![]);
    u.attached_policies = vec![pol.clone()];
    i.users = vec![u];
    assert_eq!(primitives(&analyze(&i)), ["iam:SetDefaultPolicyVersion"]);

    // Without an admin version on the shelf, SetDefaultPolicyVersion gives nothing.
    i.managed_policies[0].versions[0].document = allow(&["s3:GetObject"], "*");
    assert!(primitives(&analyze(&i)).is_empty());

    // CreatePolicyVersion on a policy attached to someone else is not counted.
    let mut j = inv();
    j.managed_policies = vec![managed(
        "theirs",
        vec![("v1", true, allow(&["s3:GetObject"], "*"))],
    )];
    j.users = vec![user("me", vec![allow(&["iam:CreatePolicyVersion"], "*")])];
    assert!(primitives(&analyze(&j)).is_empty());
}

#[test]
fn aws_managed_policies_cannot_be_rewritten() {
    let mut i = inv();
    let ro = "arn:aws:iam::aws:policy/ReadOnlyAccess".to_string();
    i.managed_policies = vec![ManagedPolicy {
        name: "ReadOnlyAccess".into(),
        arn: ro.clone(),
        versions: vec![PolicyVersion {
            version_id: "v1".into(),
            is_default: true,
            document: allow(&["s3:Get*"], "*"),
        }],
    }];
    let mut u = user("me", vec![allow(&["iam:CreatePolicyVersion"], "*")]);
    u.attached_policies = vec![ro];
    i.users = vec![u];
    assert!(primitives(&analyze(&i)).is_empty());
}

fn pass_role_case(trusted: &str, actions: &[&str], profile: bool) -> Vec<String> {
    let mut i = inv();
    let mut r = role("target", trust_service(trusted), vec![admin_doc()]);
    if profile {
        r = with_profile(r);
    }
    i.roles = vec![r];
    let mut all = vec!["iam:PassRole"];
    all.extend_from_slice(actions);
    i.users = vec![user("me", vec![allow(&all, "*")])];
    primitives(&analyze(&i))
}

#[test]
fn pass_role_primitives_need_the_right_service_and_action() {
    assert_eq!(
        pass_role_case("ec2.amazonaws.com", &["ec2:RunInstances"], true),
        ["iam:PassRole + ec2:RunInstances"]
    );
    // No instance profile holds the role: RunInstances cannot hand it out.
    assert!(pass_role_case("ec2.amazonaws.com", &["ec2:RunInstances"], false).is_empty());
    // Trusted by Lambda, but the caller can only launch instances.
    assert!(pass_role_case("lambda.amazonaws.com", &["ec2:RunInstances"], true).is_empty());
    // CreateFunction alone cannot run the code.
    assert!(pass_role_case("lambda.amazonaws.com", &["lambda:CreateFunction"], false).is_empty());
    assert_eq!(
        pass_role_case(
            "lambda.amazonaws.com",
            &["lambda:CreateFunction", "lambda:InvokeFunction"],
            false
        ),
        ["iam:PassRole + lambda:CreateFunction + lambda:InvokeFunction"]
    );
    assert_eq!(
        pass_role_case(
            "cloudformation.amazonaws.com",
            &["cloudformation:CreateStack"],
            false
        ),
        ["iam:PassRole + cloudformation:CreateStack"]
    );
    assert_eq!(
        pass_role_case(
            "glue.amazonaws.com",
            &["glue:CreateJob", "glue:StartJobRun"],
            false
        ),
        ["iam:PassRole + glue:CreateJob + glue:StartJobRun"]
    );
    assert_eq!(
        pass_role_case("glue.amazonaws.com", &["glue:CreateDevEndpoint"], false),
        ["iam:PassRole + glue:CreateDevEndpoint"]
    );
    assert_eq!(
        pass_role_case("datapipeline.amazonaws.com",
            &["datapipeline:CreatePipeline", "datapipeline:PutPipelineDefinition", "datapipeline:ActivatePipeline"], false),
        ["iam:PassRole + datapipeline:CreatePipeline + datapipeline:PutPipelineDefinition + datapipeline:ActivatePipeline"]
    );
    assert!(pass_role_case(
        "datapipeline.amazonaws.com",
        &["datapipeline:CreatePipeline"],
        false
    )
    .is_empty());
}

#[test]
fn pass_role_scoped_to_a_harmless_role_is_not_an_escalation() {
    let mut i = inv();
    i.roles = vec![
        with_profile(role(
            "admin",
            trust_service("ec2.amazonaws.com"),
            vec![admin_doc()],
        )),
        with_profile(role(
            "small",
            trust_service("ec2.amazonaws.com"),
            vec![allow(&["s3:GetObject"], "*")],
        )),
    ];
    i.users = vec![user(
        "me",
        vec![
            allow(&["iam:PassRole"], &arn("role", "small")),
            allow(&["ec2:RunInstances"], "*"),
        ],
    )];
    assert!(analyze(&i).paths.is_empty());
}

#[test]
fn taking_over_admin_users_and_roles() {
    let mut i = inv();
    let mut boss = user("boss", vec![]);
    boss.attached_policies = vec!["arn:aws:iam::aws:policy/AdministratorAccess".into()];
    i.roles = vec![role(
        "admin",
        trust_service("ec2.amazonaws.com"),
        vec![admin_doc()],
    )];
    i.users = vec![
        boss,
        user(
            "keys",
            vec![allow(&["iam:CreateAccessKey"], &arn("user", "boss"))],
        ),
        user(
            "console",
            vec![allow(
                &["iam:UpdateLoginProfile", "iam:CreateLoginProfile"],
                &arn("user", "*"),
            )],
        ),
        user(
            "trust",
            vec![allow(
                &["iam:UpdateAssumeRolePolicy"],
                &arn("role", "admin"),
            )],
        ),
    ];
    let r = analyze(&i);
    assert_eq!(
        primitives(&r),
        [
            "iam:CreateAccessKey",
            "iam:CreateLoginProfile",
            "iam:UpdateAssumeRolePolicy",
            "iam:UpdateLoginProfile"
        ]
    );
    let keys = of(&r, Outcome::PrivilegeEscalation)
        .into_iter()
        .find(|p| p.source.name == "keys")
        .unwrap();
    assert_eq!(keys.steps[0].to, arn("user", "boss"));
}

#[test]
fn an_explicit_deny_removes_the_escalation() {
    let me = user(
        "me",
        vec![json!({"Statement": [
            {"Effect": "Allow", "Action": "iam:*", "Resource": "*"},
            {"Effect": "Deny", "Action": ["iam:Attach*", "iam:Put*", "iam:Create*", "iam:Update*",
                                          "iam:AddUserToGroup", "iam:SetDefaultPolicyVersion", "iam:PassRole"], "Resource": "*"}
        ]})],
    );
    assert!(escalates(me).is_empty());
}

#[test]
fn a_permissions_boundary_caps_self_modification() {
    let mut i = inv();
    let b = arn("policy", "boundary");
    i.managed_policies = vec![managed(
        "boundary",
        vec![("v1", true, allow(&["iam:*", "s3:*"], "*"))],
    )];
    let mut u = user("me", vec![allow(&["iam:AttachUserPolicy"], "*")]);
    u.permissions_boundary = Some(b.clone());
    i.users = vec![u.clone()];
    assert!(primitives(&analyze(&i)).is_empty());

    // ...unless it can delete its own boundary.
    u.inline_policies.push(InlinePolicy {
        name: "x".into(),
        document: allow(&["iam:DeleteUserPermissionsBoundary"], "*"),
    });
    i.users = vec![u];
    assert_eq!(
        primitives(&analyze(&i)),
        ["iam:AttachUserPolicy + iam:DeleteUserPermissionsBoundary"]
    );
}

#[test]
fn conditional_permissions_lower_the_severity_and_say_so() {
    let mut i = inv();
    i.users = vec![user(
        "me",
        vec![
            json!({"Statement": [{"Effect": "Allow", "Action": "iam:PutUserPolicy",
        "Resource": "*", "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}}}]}),
        ],
    )];
    let r = analyze(&i);
    assert_eq!(r.paths.len(), 1);
    assert!(r.paths[0].conditional);
    assert_eq!(r.paths[0].severity, Severity::Medium);
    assert_eq!(r.paths[0].level, 1);
}

// ── internet exposure ──

#[test]
fn exposure_needs_running_public_and_open() {
    let base = || {
        let mut i = inv();
        i.roles = vec![with_profile(role(
            "admin",
            trust_service("ec2.amazonaws.com"),
            vec![admin_doc()],
        ))];
        i.security_groups = vec![open_sg("sg-open"), closed_sg("sg-closed")];
        i
    };
    let count = |i: &Inventory| of(&analyze(i), Outcome::PublicExposureToAdmin).len();

    let mut i = base();
    i.instances = vec![instance("i-1", "sg-open", Some("1.2.3.4"), Some("admin"))];
    assert_eq!(count(&i), 1);

    i.instances[0].state = "stopped".into();
    assert_eq!(count(&i), 0);

    let mut i = base();
    i.instances = vec![instance("i-1", "sg-open", None, Some("admin"))];
    assert_eq!(count(&i), 0, "no public address");

    let mut i = base();
    i.instances = vec![instance("i-1", "sg-closed", Some("1.2.3.4"), Some("admin"))];
    assert_eq!(count(&i), 0, "security group not open to the world");

    // IPv6: ::/0 matters only with an IPv6 address.
    let mut i = base();
    i.security_groups = vec![SecurityGroup {
        id: "sg-6".into(),
        name: "v6".into(),
        ingress: vec![IngressRule {
            protocol: "-1".into(),
            ipv6_ranges: vec!["::/0".into()],
            ..Default::default()
        }],
    }];
    i.instances = vec![instance("i-1", "sg-6", Some("1.2.3.4"), Some("admin"))];
    assert_eq!(count(&i), 0);
    i.instances[0].ipv6_addresses = vec!["2600:1f18::1".into()];
    assert_eq!(count(&i), 1);
    let r = analyze(&i);
    assert!(
        r.paths[0].steps[0].detail.contains("all traffic from ::/0"),
        "{}",
        r.paths[0].steps[0].detail
    );

    // A role that does not trust EC2 gives the instance no credentials.
    let mut i = base();
    i.roles = vec![with_profile(role(
        "admin",
        trust_service("lambda.amazonaws.com"),
        vec![admin_doc()],
    ))];
    i.instances = vec![instance("i-1", "sg-open", Some("1.2.3.4"), Some("admin"))];
    assert_eq!(count(&i), 0);
}

#[test]
fn exposure_follows_role_chaining_and_escalation() {
    let mut i = inv();
    i.roles = vec![
        with_profile(role(
            "web",
            trust_service("ec2.amazonaws.com"),
            vec![allow(&["sts:AssumeRole"], &arn("role", "ops"))],
        )),
        role(
            "ops",
            trust_aws(&arn("role", "web")),
            vec![allow(&["sts:AssumeRole"], "*")],
        ),
        role(
            "admin",
            trust_aws(&format!("arn:aws:iam::{ACCT}:root")),
            vec![admin_doc()],
        ),
    ];
    i.security_groups = vec![open_sg("sg")];
    i.instances = vec![instance("i-1", "sg", Some("1.2.3.4"), Some("web"))];
    let r = analyze(&i);
    let e = of(&r, Outcome::PublicExposureToAdmin);
    assert_eq!(e.len(), 1);
    let hops: Vec<&str> = e[0].steps.iter().map(|s| s.to.as_str()).collect();
    assert_eq!(
        hops[1..],
        [
            arn("role", "web"),
            arn("role", "ops"),
            arn("role", "admin"),
            format!("aws:account:{ACCT}:admin")
        ]
    );

    // `web` can assume `admin` only through the account root trust, which
    // needs web's own policy to allow it: it does not, so the chain goes
    // through ops. Remove ops' permission and the path disappears.
    i.roles[1].inline_policies.clear();
    assert!(of(&analyze(&i), Outcome::PublicExposureToAdmin).is_empty());

    // An exposed instance whose role can escalate is as good as admin.
    let mut j = inv();
    j.roles = vec![with_profile(role(
        "web",
        trust_service("ec2.amazonaws.com"),
        vec![allow(&["iam:PutRolePolicy"], &arn("role", "web"))],
    ))];
    j.security_groups = vec![open_sg("sg")];
    j.instances = vec![instance("i-1", "sg", Some("1.2.3.4"), Some("web"))];
    let r = analyze(&j);
    let e = of(&r, Outcome::PublicExposureToAdmin);
    assert_eq!(e.len(), 1);
    assert_eq!(
        e[0].steps.last().unwrap().primitive.as_deref(),
        Some("iam:PutRolePolicy")
    );
    assert_eq!(of(&r, Outcome::PrivilegeEscalation).len(), 1);
}

#[test]
fn lambda_function_urls_without_auth_are_exposed() {
    let mut i = inv();
    i.roles = vec![role(
        "fn-admin",
        trust_service("lambda.amazonaws.com"),
        vec![admin_doc()],
    )];
    i.functions = vec![
        Function {
            name: "open".into(),
            arn: format!("arn:aws:lambda:us-east-1:{ACCT}:function:open"),
            role_arn: arn("role", "fn-admin"),
            url_auth_type: Some("NONE".into()),
            url: Some("https://x.lambda-url.us-east-1.on.aws/".into()),
        },
        Function {
            name: "iam-auth".into(),
            arn: format!("arn:aws:lambda:us-east-1:{ACCT}:function:iam-auth"),
            role_arn: arn("role", "fn-admin"),
            url_auth_type: Some("AWS_IAM".into()),
            url: None,
        },
        Function {
            name: "no-url".into(),
            arn: format!("arn:aws:lambda:us-east-1:{ACCT}:function:no-url"),
            role_arn: arn("role", "fn-admin"),
            ..Default::default()
        },
    ];
    let r = analyze(&i);
    let e = of(&r, Outcome::PublicExposureToAdmin);
    assert_eq!(e.len(), 1);
    assert!(e[0].title.contains("Lambda function open"));
    assert_eq!(e[0].steps[1].kind, EdgeKind::ExecutionRole);
}

#[test]
fn a_role_anyone_can_assume() {
    let mut i = inv();
    i.roles = vec![role("public-admin", trust_aws("*"), vec![admin_doc()])];
    let r = analyze(&i);
    let e = of(&r, Outcome::PublicExposureToAdmin);
    assert_eq!(e.len(), 1);
    assert_eq!(e[0].steps.len(), 2);

    // Restricted to the organization: not public.
    i.roles[0].trust_policy = json!({"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-123"}}}]});
    assert!(analyze(&i).paths.is_empty());
}

#[test]
fn account_root_trust_needs_the_callers_permission_and_respects_deny() {
    let mut i = inv();
    i.roles = vec![
        with_profile(role("web", trust_service("ec2.amazonaws.com"), vec![])),
        role("admin", trust_aws(ACCT), vec![admin_doc()]),
    ];
    i.security_groups = vec![open_sg("sg")];
    i.instances = vec![instance("i-1", "sg", Some("1.2.3.4"), Some("web"))];
    assert!(of(&analyze(&i), Outcome::PublicExposureToAdmin).is_empty());

    i.roles[0].inline_policies.push(InlinePolicy {
        name: "a".into(),
        document: allow(&["sts:AssumeRole"], "*"),
    });
    assert_eq!(of(&analyze(&i), Outcome::PublicExposureToAdmin).len(), 1);

    // Named directly in the trust policy: no identity permission needed,
    // but an explicit deny still wins.
    i.roles[0].inline_policies = vec![InlinePolicy {
        name: "d".into(),
        document: json!({"Statement": [
        {"Effect": "Deny", "Action": "sts:AssumeRole", "Resource": "*"}]}),
    }];
    i.roles[1].trust_policy = trust_aws(&arn("role", "web"));
    assert!(of(&analyze(&i), Outcome::PublicExposureToAdmin).is_empty());
    i.roles[0].inline_policies.clear();
    assert_eq!(of(&analyze(&i), Outcome::PublicExposureToAdmin).len(), 1);
}

// ── public data ──

fn bucket(name: &str) -> Bucket {
    Bucket {
        name: name.into(),
        region: "us-east-1".into(),
        ..Default::default()
    }
}

#[test]
fn anonymous_buckets() {
    let public_policy = json!({"Statement": [
        {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::web/*"},
        {"Effect": "Deny", "Principal": "*", "Action": "s3:*", "Resource": "arn:aws:s3:::web/*",
         "Condition": {"Bool": {"aws:SecureTransport": "false"}}}
    ]});
    let mut i = inv();
    let mut web = bucket("web");
    web.policy = Some(public_policy.clone());
    let mut acl = bucket("acl");
    acl.acl_grants = vec![AclGrant {
        grantee_uri: Some("http://acs.amazonaws.com/groups/global/AllUsers".into()),
        permission: "READ".into(),
    }];
    let mut vpce = bucket("vpce");
    vpce.policy = Some(
        json!({"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject",
        "Resource": "arn:aws:s3:::vpce/*", "Condition": {"StringEquals": {"aws:SourceVpce": "vpce-1"}}}]}),
    );
    let mut blocked = bucket("blocked");
    blocked.policy = Some(
        json!({"Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "s3:*", "Resource": "*"}]}),
    );
    blocked.public_access_block = Some(PublicAccessBlock {
        restrict_public_buckets: true,
        ..Default::default()
    });
    let mut private_acl = bucket("private-acl");
    private_acl.acl_grants = vec![AclGrant {
        grantee_uri: None,
        permission: "FULL_CONTROL".into(),
    }];
    i.buckets = vec![web, acl, vpce, blocked, private_acl, bucket("plain")];
    let r = analyze(&i);
    let mut names: Vec<&str> = of(&r, Outcome::PublicData)
        .iter()
        .map(|p| p.target.name.as_str())
        .collect();
    names.sort();
    assert_eq!(names, ["acl", "web"], "{:#?}", r.paths);
    assert!(of(&r, Outcome::PublicData)
        .iter()
        .all(|p| p.severity == Severity::High && p.steps.len() == 1));

    // The account-level block covers every bucket.
    i.account_public_access_block = Some(PublicAccessBlock {
        ignore_public_acls: true,
        restrict_public_buckets: true,
        ..Default::default()
    });
    assert!(analyze(&i).paths.is_empty());
}

#[test]
fn data_reachable_from_an_exposed_workload() {
    let mut i = inv();
    i.roles = vec![with_profile(role(
        "web",
        trust_service("ec2.amazonaws.com"),
        vec![
            allow(&["s3:GetObject"], "arn:aws:s3:::customer-data/*"),
            allow(
                &["secretsmanager:GetSecretValue"],
                &format!("arn:aws:secretsmanager:us-east-1:{ACCT}:secret:db-*"),
            ),
        ],
    ))];
    i.buckets = vec![bucket("customer-data"), bucket("other")];
    i.secrets = vec![
        DataResource {
            name: "db-password".into(),
            arn: format!("arn:aws:secretsmanager:us-east-1:{ACCT}:secret:db-password-AbCdEf"),
        },
        DataResource {
            name: "api".into(),
            arn: format!("arn:aws:secretsmanager:us-east-1:{ACCT}:secret:api-XyZ"),
        },
    ];
    i.kms_keys = vec![DataResource {
        name: "k".into(),
        arn: format!("arn:aws:kms:us-east-1:{ACCT}:key/1"),
    }];
    i.security_groups = vec![open_sg("sg")];
    i.instances = vec![instance("i-1", "sg", Some("1.2.3.4"), Some("web"))];
    let r = analyze(&i);
    let mut names: Vec<&str> = of(&r, Outcome::PublicData)
        .iter()
        .map(|p| p.target.name.as_str())
        .collect();
    names.sort();
    assert_eq!(names, ["customer-data", "db-password"]);
    assert!(of(&r, Outcome::PublicData)[0]
        .title
        .contains("through internet-exposed EC2 instance i-1"));

    // Not exposed: the same reads are not a path.
    i.instances[0].public_ip = None;
    assert!(analyze(&i).paths.is_empty());
}

#[test]
fn an_admin_workload_is_reported_once_not_once_per_bucket() {
    let mut i = moto_like();
    i.buckets = (0..5).map(|n| bucket(&format!("b{n}"))).collect();
    let r = analyze(&i);
    assert!(of(&r, Outcome::PublicData).is_empty());
    assert_eq!(of(&r, Outcome::PublicExposureToAdmin).len(), 1);
}

// ── robustness ──

#[test]
fn what_is_missing_is_reported_as_a_gap() {
    let mut i = inv();
    let mut u = user("me", vec![]);
    u.attached_policies = vec![arn("policy", "not-gathered")];
    u.groups = vec!["ghost".into()];
    i.users = vec![u];
    i.roles = vec![role("bad-trust", json!("not a policy"), vec![])];
    let r = analyze(&i);
    assert!(r.paths.is_empty());
    assert_eq!(r.gaps.len(), 3, "{:?}", r.gaps);
    assert!(r.gaps.iter().any(|g| g.contains("not-gathered")));
    assert!(r.gaps.iter().any(|g| g.contains("group ghost")));
    assert!(r.gaps.iter().any(|g| g.contains("trust policy")));
}

#[test]
fn inventory_round_trips_through_json() {
    let i = moto_like();
    let text = serde_json::to_string(&i).unwrap();
    let back: Inventory = serde_json::from_str(&text).unwrap();
    assert_eq!(analyze(&back).paths, analyze(&i).paths);
    // Missing fields default, so a hand-written snapshot can stay short.
    let small: Inventory = serde_json::from_value(
        json!({"account_id": ACCT, "users": [{"name": "x", "arn": arn("user", "x")}]}),
    )
    .unwrap();
    assert!(analyze(&small).paths.is_empty());
}
