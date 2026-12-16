use crate::config::get_config_or_env;
use crate::error::ProviderError;
use crate::traits::Provider;
use serde_json::{json, Value};

pub(crate) const RESOURCE_TYPES: &[&str] = &[
    // Organization
    "organization",
    "members",
    "outside_collaborators",
    "teams",
    "webhooks",
    "audit_log",
    "security_managers",
    "custom_roles",
    // Repositories
    "repositories",
    "rulesets",
    "environments",
    "deploy_keys",
    "autolinks",
    // Security & alerts
    "dependabot_alerts",
    "secret_scanning_alerts",
    "code_scanning_alerts",
    // Actions
    "actions_permissions",
    "actions_org_secrets",
    "actions_org_variables",
    "actions_runners",
    "actions_workflows",
    // Packages & Copilot
    "packages",
    "copilot_usage",
    // Code & content
    "codeowners",
    "community_metrics",
];

pub struct GithubProvider {
    token: String,
    org: String,
    client: reqwest::Client,
}

/// The token of a logged-in GitHub CLI (`gh auth token`), so a workstation
/// needs nothing more than `gh auth login`.
fn gh_cli_token() -> Option<String> {
    let out = std::process::Command::new("gh").args(["auth", "token"]).output().ok()?;
    let token = String::from_utf8(out.stdout).ok()?.trim().to_string();
    (out.status.success() && !token.is_empty()).then_some(token)
}

impl GithubProvider {
    pub fn new(config: Value) -> Result<Self, ProviderError> {
        let token = get_config_or_env(&config, "TOKEN", Some("GITHUB"))
            .or_else(|| get_config_or_env(&config, "GITHUB_TOKEN", None))
            .or_else(gh_cli_token)
            .ok_or_else(|| {
                ProviderError::InvalidConfig(
                    "GitHub provider requires TOKEN (config, GITHUB_TOKEN, or env)".into(),
                )
            })?;

        let org = get_config_or_env(&config, "ORG", Some("GITHUB"))
            .or_else(|| get_config_or_env(&config, "GITHUB_ORG", None))
            .ok_or_else(|| {
                ProviderError::InvalidConfig(
                    "GitHub provider requires ORG (config, GITHUB_ORG, or env)".into(),
                )
            })?;

        let client = reqwest::Client::builder()
            .user_agent("kxn")
            .build()
            .map_err(|e| ProviderError::Connection(format!("HTTP client: {}", e)))?;

        Ok(Self { token, org, client })
    }

    async fn api_get(&self, path: &str) -> Result<Value, ProviderError> {
        let url = if path.starts_with("https://") {
            path.to_string()
        } else {
            format!("https://api.github.com{}", path)
        };

        let resp = self
            .client
            .get(&url)
            .bearer_auth(&self.token)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .send()
            .await
            .map_err(|e| ProviderError::Connection(format!("GitHub API: {}", e)))?;

        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(ProviderError::Connection(format!(
                "GitHub API {} {}: {}",
                status.as_u16(),
                path,
                body.chars().take(200).collect::<String>()
            )));
        }

        resp.json::<Value>()
            .await
            .map_err(|e| ProviderError::Connection(format!("GitHub JSON parse: {}", e)))
    }

    /// GET that returns 204/404 as a boolean (e.g. vulnerability-alerts check).
    async fn api_check(&self, path: &str) -> bool {
        let url = format!("https://api.github.com{}", path);
        match self
            .client
            .get(&url)
            .bearer_auth(&self.token)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .send()
            .await
        {
            Ok(r) => r.status().as_u16() == 204,
            Err(_) => false,
        }
    }

    /// GET on `/automated-security-fixes`: GitHub answers 200 with
    /// `{"enabled": bool, "paused": bool}` (older API versions answered 204).
    async fn automated_security_fixes_enabled(&self, path: &str) -> bool {
        let url = format!("https://api.github.com{}", path);
        let resp = match self
            .client
            .get(&url)
            .bearer_auth(&self.token)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .send()
            .await
        {
            Ok(r) => r,
            Err(_) => return false,
        };
        match resp.status().as_u16() {
            204 => true,
            200 => resp
                .json::<Value>()
                .await
                .map(|v| security_fixes_active(&v))
                .unwrap_or(false),
            _ => false,
        }
    }

    /// Count the items of a list endpoint by following `Link: rel="next"`.
    /// Needed for endpoints with cursor pagination (Dependabot alerts
    /// reject the `page` parameter with a 400). `Ok(None)` when the feature
    /// is not in use: 404 (no code scanning analysis) or a 403 saying that
    /// Advanced Security is off for the repository.
    async fn api_count_linked(&self, path: &str) -> Result<Option<usize>, ProviderError> {
        let separator = if path.contains('?') { '&' } else { '?' };
        let mut next = Some(format!(
            "https://api.github.com{}{}per_page=100",
            path, separator
        ));
        let mut count = 0usize;
        let mut pages = 0u32;
        while let Some(url) = next.take() {
            pages += 1;
            if pages > 100 {
                break;
            }
            let resp = self
                .client
                .get(&url)
                .bearer_auth(&self.token)
                .header("Accept", "application/vnd.github+json")
                .header("X-GitHub-Api-Version", "2022-11-28")
                .send()
                .await
                .map_err(|e| ProviderError::Connection(format!("GitHub API: {}", e)))?;
            match resp.status().as_u16() {
                404 => return Ok(None),
                403 => {
                    let body = resp.text().await.unwrap_or_default();
                    if feature_unavailable(&body) {
                        return Ok(None);
                    }
                    return Err(ProviderError::Connection(format!(
                        "GitHub API 403 {}: {}",
                        path,
                        body.chars().take(200).collect::<String>()
                    )));
                }
                _ => {}
            }
            if !resp.status().is_success() {
                return Err(ProviderError::Connection(format!(
                    "GitHub API {} {}",
                    resp.status().as_u16(),
                    path
                )));
            }
            next = resp
                .headers()
                .get("link")
                .and_then(|h| h.to_str().ok())
                .and_then(next_link);
            let body = resp
                .json::<Value>()
                .await
                .map_err(|e| ProviderError::Connection(format!("GitHub JSON parse: {}", e)))?;
            count += body.as_array().map(Vec::len).unwrap_or(0);
        }
        Ok(Some(count))
    }

    /// Paginated GET — fetches all pages and returns a flat array.
    async fn api_get_all(&self, path: &str) -> Result<Vec<Value>, ProviderError> {
        let mut results = Vec::new();
        let mut page = 1u32;
        let separator = if path.contains('?') { '&' } else { '?' };

        loop {
            let url = format!(
                "https://api.github.com{}{}per_page=100&page={}",
                path, separator, page
            );
            let resp = self
                .client
                .get(&url)
                .bearer_auth(&self.token)
                .header("Accept", "application/vnd.github+json")
                .header("X-GitHub-Api-Version", "2022-11-28")
                .send()
                .await
                .map_err(|e| ProviderError::Connection(format!("GitHub API: {}", e)))?;

            if !resp.status().is_success() {
                let status = resp.status();
                let body = resp.text().await.unwrap_or_default();
                return Err(ProviderError::Connection(format!(
                    "GitHub API {} {}: {}",
                    status.as_u16(),
                    path,
                    body.chars().take(200).collect::<String>()
                )));
            }

            let items: Vec<Value> = resp
                .json()
                .await
                .map_err(|e| ProviderError::Connection(format!("GitHub JSON parse: {}", e)))?;

            if items.is_empty() {
                break;
            }
            let count = items.len();
            results.extend(items);
            if count < 100 {
                break;
            }
            page += 1;
            if page > 10 {
                break;
            }
        }

        Ok(results)
    }

    /// GET returning a wrapped list (e.g. { "secrets": [...] }).
    async fn api_get_wrapped(
        &self,
        path: &str,
        key: &str,
    ) -> Result<Vec<Value>, ProviderError> {
        let resp = self.api_get(path).await?;
        match resp.get(key) {
            Some(Value::Array(arr)) => Ok(arr.clone()),
            _ => Ok(vec![]),
        }
    }

    // ── Organization ──────────────────────────────────────────────────

    async fn gather_organization(&self) -> Result<Vec<Value>, ProviderError> {
        let org = self.api_get(&format!("/orgs/{}", self.org)).await?;
        Ok(vec![org])
    }

    async fn gather_members(&self) -> Result<Vec<Value>, ProviderError> {
        let members = self
            .api_get_all(&format!("/orgs/{}/members", self.org))
            .await?;

        let mut enriched = Vec::with_capacity(members.len());
        for member in members {
            let login = member["login"].as_str().unwrap_or_default();
            let mut m = member.clone();

            if let Ok(membership) = self
                .api_get(&format!("/orgs/{}/memberships/{}", self.org, login))
                .await
            {
                m["role"] = membership.get("role").cloned().unwrap_or(json!("member"));
                m["state"] = membership
                    .get("state")
                    .cloned()
                    .unwrap_or(json!("unknown"));
                m["two_factor_enabled"] = membership
                    .get("two_factor_enabled")
                    .cloned()
                    .unwrap_or(json!(null));
            }

            enriched.push(m);
        }

        Ok(enriched)
    }

    async fn gather_outside_collaborators(&self) -> Result<Vec<Value>, ProviderError> {
        self.api_get_all(&format!("/orgs/{}/outside_collaborators", self.org))
            .await
    }

    async fn gather_teams(&self) -> Result<Vec<Value>, ProviderError> {
        let teams = self
            .api_get_all(&format!("/orgs/{}/teams", self.org))
            .await?;

        let mut enriched = Vec::with_capacity(teams.len());
        for team in teams {
            let slug = team["slug"].as_str().unwrap_or_default();
            let mut t = team.clone();

            // Get team members count
            if let Ok(members) = self
                .api_get_all(&format!("/orgs/{}/teams/{}/members", self.org, slug))
                .await
            {
                t["members_count"] = json!(members.len());
            }

            // Get team repos
            if let Ok(repos) = self
                .api_get_all(&format!("/orgs/{}/teams/{}/repos", self.org, slug))
                .await
            {
                t["repos_count"] = json!(repos.len());
                let repo_names: Vec<&str> = repos
                    .iter()
                    .filter_map(|r| r["name"].as_str())
                    .collect();
                t["repo_names"] = json!(repo_names);
            }

            enriched.push(t);
        }

        Ok(enriched)
    }

    async fn gather_webhooks(&self) -> Result<Vec<Value>, ProviderError> {
        let hooks = self
            .api_get_all(&format!("/orgs/{}/hooks", self.org))
            .await?;

        let enriched: Vec<Value> = hooks
            .into_iter()
            .map(|mut hook| {
                if let Some(insecure) = hook
                    .get("config")
                    .and_then(|c| c.get("insecure_ssl"))
                    .cloned()
                {
                    hook["insecure_ssl"] = insecure;
                }
                hook
            })
            .collect();

        Ok(enriched)
    }

    async fn gather_audit_log(&self) -> Result<Vec<Value>, ProviderError> {
        // Last 100 events (most recent)
        self.api_get_all(&format!(
            "/orgs/{}/audit-log?include=all",
            self.org
        ))
        .await
    }

    async fn gather_security_managers(&self) -> Result<Vec<Value>, ProviderError> {
        self.api_get_all(&format!(
            "/orgs/{}/security-managers",
            self.org
        ))
        .await
    }

    async fn gather_custom_roles(&self) -> Result<Vec<Value>, ProviderError> {
        let resp = self
            .api_get(&format!("/orgs/{}/custom-repository-roles", self.org))
            .await?;
        match resp.get("custom_roles") {
            Some(Value::Array(arr)) => Ok(arr.clone()),
            _ => Ok(vec![]),
        }
    }

    // ── Repositories ──────────────────────────────────────────────────

    async fn gather_repositories(&self) -> Result<Vec<Value>, ProviderError> {
        let repos = self
            .api_get_all(&format!("/orgs/{}/repos", self.org))
            .await?;

        let mut enriched = Vec::with_capacity(repos.len());
        for repo in repos {
            let name = repo["name"].as_str().unwrap_or_default();
            let default_branch = repo["default_branch"].as_str().unwrap_or("main");

            let mut r = repo.clone();

            // Branch protection: classic protection plus every ruleset
            // (repository or organization) that applies to the branch.
            let classic = self
                .api_get(&format!(
                    "/repos/{}/{}/branches/{}/protection",
                    self.org, name, default_branch
                ))
                .await
                .ok();
            let rules = match self
                .api_get(&format!(
                    "/repos/{}/{}/rules/branches/{}",
                    self.org, name, default_branch
                ))
                .await
            {
                Ok(Value::Array(arr)) => arr,
                _ => vec![],
            };
            r["default_branch_protection"] = effective_branch_protection(classic.as_ref(), &rules);

            // Vulnerability alerts (204 = enabled)
            r["vulnerability_alerts_enabled"] = json!(
                self.api_check(&format!(
                    "/repos/{}/{}/vulnerability-alerts",
                    self.org, name
                ))
                .await
            );

            // Automated security fixes (200 {"enabled": true} or 204 = enabled)
            r["automated_security_fixes_enabled"] = json!(
                self.automated_security_fixes_enabled(&format!(
                    "/repos/{}/{}/automated-security-fixes",
                    self.org, name
                ))
                .await
            );

            // The org listing leaves out some fields (merge settings, and
            // `security_and_analysis` for non-admins): read them from the
            // repository itself when they are missing.
            if REPO_DETAIL_FIELDS
                .iter()
                .any(|k| repo.get(*k).is_none_or(Value::is_null))
            {
                if let Ok(full) = self.api_get(&format!("/repos/{}/{}", self.org, name)).await {
                    for key in REPO_DETAIL_FIELDS {
                        if r.get(key).is_none_or(Value::is_null) {
                            if let Some(v) = full.get(key) {
                                r[key] = v.clone();
                            }
                        }
                    }
                }
            }

            // Secret scanning and Dependabot security updates live in the
            // repository's `security_and_analysis` object.
            let security = r
                .get("security_and_analysis")
                .filter(|v| v.is_object())
                .cloned();
            if let Some(settings) = security {
                for key in [
                    "secret_scanning",
                    "secret_scanning_push_protection",
                    "dependabot_security_updates",
                ] {
                    r[key] = settings
                        .get(key)
                        .cloned()
                        .unwrap_or(json!({"status": "disabled"}));
                }
            }

            // Open critical/high alerts. Left unset when the token cannot
            // read them, so the rule reports the repo instead of passing it.
            // Dependabot alerts turned off are reported by repo-4.
            if let Ok(Some(n)) = self
                .api_count_linked(&format!(
                    "/repos/{}/{}/dependabot/alerts?state=open&severity=critical,high",
                    self.org, name
                ))
                .await
            {
                r["dependabot_open_critical_high"] = json!(n);
            }
            match self
                .api_count_linked(&format!(
                    "/repos/{}/{}/code-scanning/alerts?state=open&severity=critical,high,error",
                    self.org, name
                ))
                .await
            {
                Ok(Some(n)) => {
                    r["code_scanning_enabled"] = json!(true);
                    r["code_scanning_open_critical_high"] = json!(n);
                }
                Ok(None) => r["code_scanning_enabled"] = json!(false),
                Err(_) => {}
            }

            enriched.push(r);
        }

        Ok(enriched)
    }

    async fn gather_rulesets(&self) -> Result<Vec<Value>, ProviderError> {
        self.api_get_all(&format!("/orgs/{}/rulesets", self.org))
            .await
    }

    async fn gather_environments(&self) -> Result<Vec<Value>, ProviderError> {
        let repos = self
            .api_get_all(&format!("/orgs/{}/repos", self.org))
            .await?;

        let mut all_envs = Vec::new();
        for repo in &repos {
            let name = repo["name"].as_str().unwrap_or_default();
            if let Ok(resp) = self
                .api_get(&format!(
                    "/repos/{}/{}/environments",
                    self.org, name
                ))
                .await
            {
                if let Some(Value::Array(envs)) = resp.get("environments") {
                    for env in envs {
                        let mut e = env.clone();
                        e["repository"] = json!(name);
                        all_envs.push(e);
                    }
                }
            }
        }

        Ok(all_envs)
    }

    async fn gather_deploy_keys(&self) -> Result<Vec<Value>, ProviderError> {
        let repos = self
            .api_get_all(&format!("/orgs/{}/repos", self.org))
            .await?;

        let mut all_keys = Vec::new();
        for repo in &repos {
            let name = repo["name"].as_str().unwrap_or_default();
            if let Ok(keys) = self
                .api_get_all(&format!("/repos/{}/{}/keys", self.org, name))
                .await
            {
                for key in keys {
                    let mut k = key.clone();
                    k["repository"] = json!(name);
                    all_keys.push(k);
                }
            }
        }

        Ok(all_keys)
    }

    async fn gather_autolinks(&self) -> Result<Vec<Value>, ProviderError> {
        let repos = self
            .api_get_all(&format!("/orgs/{}/repos", self.org))
            .await?;

        let mut all_autolinks = Vec::new();
        for repo in &repos {
            let name = repo["name"].as_str().unwrap_or_default();
            if let Ok(links) = self
                .api_get_all(&format!(
                    "/repos/{}/{}/autolinks",
                    self.org, name
                ))
                .await
            {
                for link in links {
                    let mut l = link.clone();
                    l["repository"] = json!(name);
                    all_autolinks.push(l);
                }
            }
        }

        Ok(all_autolinks)
    }

    // ── Security & alerts ─────────────────────────────────────────────

    async fn gather_dependabot_alerts(&self) -> Result<Vec<Value>, ProviderError> {
        self.api_get_all(&format!(
            "/orgs/{}/dependabot/alerts?state=open",
            self.org
        ))
        .await
    }

    async fn gather_secret_scanning_alerts(&self) -> Result<Vec<Value>, ProviderError> {
        self.api_get_all(&format!(
            "/orgs/{}/secret-scanning/alerts?state=open",
            self.org
        ))
        .await
    }

    async fn gather_code_scanning_alerts(&self) -> Result<Vec<Value>, ProviderError> {
        self.api_get_all(&format!(
            "/orgs/{}/code-scanning/alerts?state=open",
            self.org
        ))
        .await
    }

    // ── Actions ───────────────────────────────────────────────────────

    async fn gather_actions_permissions(&self) -> Result<Vec<Value>, ProviderError> {
        let perms = self
            .api_get(&format!("/orgs/{}/actions/permissions", self.org))
            .await?;
        Ok(vec![perms])
    }

    async fn gather_actions_org_secrets(&self) -> Result<Vec<Value>, ProviderError> {
        self.api_get_wrapped(
            &format!("/orgs/{}/actions/secrets", self.org),
            "secrets",
        )
        .await
    }

    async fn gather_actions_org_variables(&self) -> Result<Vec<Value>, ProviderError> {
        self.api_get_wrapped(
            &format!("/orgs/{}/actions/variables", self.org),
            "variables",
        )
        .await
    }

    async fn gather_actions_runners(&self) -> Result<Vec<Value>, ProviderError> {
        self.api_get_wrapped(
            &format!("/orgs/{}/actions/runners", self.org),
            "runners",
        )
        .await
    }

    async fn gather_actions_workflows(&self) -> Result<Vec<Value>, ProviderError> {
        let repos = self
            .api_get_all(&format!("/orgs/{}/repos", self.org))
            .await?;

        let mut all_workflows = Vec::new();
        for repo in &repos {
            let name = repo["name"].as_str().unwrap_or_default();
            if let Ok(resp) = self
                .api_get(&format!(
                    "/repos/{}/{}/actions/workflows",
                    self.org, name
                ))
                .await
            {
                if let Some(Value::Array(wfs)) = resp.get("workflows") {
                    for wf in wfs {
                        let mut w = wf.clone();
                        w["repository"] = json!(name);
                        all_workflows.push(w);
                    }
                }
            }
        }

        Ok(all_workflows)
    }

    // ── Packages & Copilot ────────────────────────────────────────────

    async fn gather_packages(&self) -> Result<Vec<Value>, ProviderError> {
        let mut all_packages = Vec::new();
        for pkg_type in &[
            "npm", "maven", "rubygems", "docker", "nuget", "container",
        ] {
            if let Ok(pkgs) = self
                .api_get_all(&format!(
                    "/orgs/{}/packages?package_type={}",
                    self.org, pkg_type
                ))
                .await
            {
                all_packages.extend(pkgs);
            }
        }
        Ok(all_packages)
    }

    async fn gather_copilot_usage(&self) -> Result<Vec<Value>, ProviderError> {
        let billing = self
            .api_get(&format!("/orgs/{}/copilot/billing", self.org))
            .await?;
        Ok(vec![billing])
    }

    // ── Code & content ────────────────────────────────────────────────

    async fn gather_codeowners(&self) -> Result<Vec<Value>, ProviderError> {
        let repos = self
            .api_get_all(&format!("/orgs/{}/repos", self.org))
            .await?;

        let mut results = Vec::new();
        for repo in &repos {
            let name = repo["name"].as_str().unwrap_or_default();

            // Check common CODEOWNERS locations
            let mut found = false;
            for path in &["CODEOWNERS", ".github/CODEOWNERS", "docs/CODEOWNERS"] {
                if let Ok(content) = self
                    .api_get(&format!(
                        "/repos/{}/{}/contents/{}",
                        self.org, name, path
                    ))
                    .await
                {
                    results.push(json!({
                        "repository": name,
                        "path": path,
                        "exists": true,
                        "size": content.get("size").unwrap_or(&json!(0)),
                    }));
                    found = true;
                    break;
                }
            }
            if !found {
                results.push(json!({
                    "repository": name,
                    "exists": false,
                }));
            }
        }

        Ok(results)
    }

    async fn gather_community_metrics(&self) -> Result<Vec<Value>, ProviderError> {
        let repos = self
            .api_get_all(&format!("/orgs/{}/repos", self.org))
            .await?;

        let mut results = Vec::new();
        for repo in &repos {
            let name = repo["name"].as_str().unwrap_or_default();
            if repo["private"].as_bool() == Some(true) {
                continue;
            }
            if let Ok(mut metrics) = self
                .api_get(&format!(
                    "/repos/{}/{}/community/profile",
                    self.org, name
                ))
                .await
            {
                metrics["repository"] = json!(name);
                results.push(metrics);
            }
        }

        Ok(results)
    }
}

/// Repository fields that `GET /orgs/{org}/repos` omits but rules read.
const REPO_DETAIL_FIELDS: [&str; 2] = ["delete_branch_on_merge", "security_and_analysis"];

/// A 403 body that means "this security feature is not available on the
/// repository" rather than "this token may not read it".
fn feature_unavailable(body: &str) -> bool {
    body.contains("Advanced Security must be enabled")
}

/// `next` URL of a GitHub `Link` header, if any.
fn next_link(header: &str) -> Option<String> {
    header.split(',').find_map(|part| {
        let (url, rel) = part.split_once(';')?;
        if rel.contains("rel=\"next\"") {
            Some(
                url.trim()
                    .trim_start_matches('<')
                    .trim_end_matches('>')
                    .to_string(),
            )
        } else {
            None
        }
    })
}

/// Body of `GET /repos/{o}/{r}/automated-security-fixes` → active or not.
fn security_fixes_active(body: &Value) -> bool {
    body.get("enabled")
        .and_then(Value::as_bool)
        .unwrap_or(false)
        && !body.get("paused").and_then(Value::as_bool).unwrap_or(false)
}

fn flag(v: Option<&Value>, key: &str) -> bool {
    v.and_then(|o| o.get(key))
        .and_then(|e| e.get("enabled"))
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

/// Effective protection of a branch: classic branch protection (the
/// `/branches/{b}/protection` body, if any) merged with the rules that
/// apply to it from rulesets (`/rules/branches/{b}`). A setting is on
/// when either source turns it on, as GitHub enforces both.
fn effective_branch_protection(classic: Option<&Value>, rules: &[Value]) -> Value {
    let reviews = classic.and_then(|bp| bp.get("required_pull_request_reviews"));
    let checks = classic.and_then(|bp| bp.get("required_status_checks"));

    let mut enabled = classic.is_some();
    let mut pr_enabled = reviews.is_some();
    let mut review_count = reviews
        .and_then(|r| r.get("required_approving_review_count"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let mut dismiss_stale = reviews
        .and_then(|r| r.get("dismiss_stale_reviews"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let mut code_owners = reviews
        .and_then(|r| r.get("require_code_owner_reviews"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let mut checks_enabled = checks.is_some();
    let mut strict = checks
        .and_then(|c| c.get("strict"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    // Without any protection, force pushes and deletions are allowed.
    let mut allow_force_pushes = classic.is_none() || flag(classic, "allow_force_pushes");
    let mut allow_deletions = classic.is_none() || flag(classic, "allow_deletions");
    let mut signatures = flag(classic, "required_signatures");
    let mut linear = flag(classic, "required_linear_history");
    let mut conversation = flag(classic, "required_conversation_resolution");

    for rule in rules {
        let params = rule.get("parameters");
        let param_bool = |k: &str| {
            params
                .and_then(|p| p.get(k))
                .and_then(Value::as_bool)
                .unwrap_or(false)
        };
        match rule.get("type").and_then(Value::as_str).unwrap_or_default() {
            "deletion" => {
                enabled = true;
                allow_deletions = false;
            }
            "non_fast_forward" => {
                enabled = true;
                allow_force_pushes = false;
            }
            "pull_request" => {
                enabled = true;
                pr_enabled = true;
                review_count = review_count.max(
                    params
                        .and_then(|p| p.get("required_approving_review_count"))
                        .and_then(Value::as_u64)
                        .unwrap_or(0),
                );
                dismiss_stale |= param_bool("dismiss_stale_reviews_on_push");
                code_owners |= param_bool("require_code_owner_review");
                conversation |= param_bool("required_review_thread_resolution");
            }
            "required_status_checks" => {
                enabled = true;
                checks_enabled = true;
                strict |= param_bool("strict_required_status_checks_policy");
            }
            "required_signatures" => {
                enabled = true;
                signatures = true;
            }
            "required_linear_history" => {
                enabled = true;
                linear = true;
            }
            _ => {}
        }
    }

    let mut out = json!({
        "enabled": enabled,
        "source": match (classic.is_some(), enabled && !rules.is_empty()) {
            (true, true) => "branch_protection+rulesets",
            (true, false) => "branch_protection",
            (false, true) => "rulesets",
            (false, false) => "none",
        },
        "required_pull_request_reviews": {
            "enabled": pr_enabled,
            "required_approving_review_count": review_count,
            "dismiss_stale_reviews": dismiss_stale,
            "require_code_owner_reviews": code_owners,
        },
        "required_status_checks": { "enabled": checks_enabled, "strict": strict },
        "allow_force_pushes": allow_force_pushes,
        "allow_deletions": allow_deletions,
        "required_signatures": signatures,
        "required_linear_history": linear,
        "required_conversation_resolution": conversation,
    });
    if classic.is_some() {
        // Rulesets have no equivalent: bypass is per actor, not a flag.
        out["enforce_admins"] = json!(flag(classic, "enforce_admins"));
    }
    out
}

#[async_trait::async_trait]
impl Provider for GithubProvider {
    fn name(&self) -> &str {
        "github"
    }

    async fn resource_types(&self) -> Result<Vec<String>, ProviderError> {
        Ok(RESOURCE_TYPES.iter().map(|s| s.to_string()).collect())
    }

    async fn gather(&self, resource_type: &str) -> Result<Vec<Value>, ProviderError> {
        match resource_type {
            "organization" => self.gather_organization().await,
            "members" => self.gather_members().await,
            "outside_collaborators" => self.gather_outside_collaborators().await,
            "teams" => self.gather_teams().await,
            "webhooks" => self.gather_webhooks().await,
            "audit_log" => self.gather_audit_log().await,
            "security_managers" => self.gather_security_managers().await,
            "custom_roles" => self.gather_custom_roles().await,
            "repositories" => self.gather_repositories().await,
            "rulesets" => self.gather_rulesets().await,
            "environments" => self.gather_environments().await,
            "deploy_keys" => self.gather_deploy_keys().await,
            "autolinks" => self.gather_autolinks().await,
            "dependabot_alerts" => self.gather_dependabot_alerts().await,
            "secret_scanning_alerts" => self.gather_secret_scanning_alerts().await,
            "code_scanning_alerts" => self.gather_code_scanning_alerts().await,
            "actions_permissions" => self.gather_actions_permissions().await,
            "actions_org_secrets" => self.gather_actions_org_secrets().await,
            "actions_org_variables" => self.gather_actions_org_variables().await,
            "actions_runners" => self.gather_actions_runners().await,
            "actions_workflows" => self.gather_actions_workflows().await,
            "packages" => self.gather_packages().await,
            "copilot_usage" => self.gather_copilot_usage().await,
            "codeowners" => self.gather_codeowners().await,
            "community_metrics" => self.gather_community_metrics().await,
            _ => Err(ProviderError::UnsupportedResourceType(
                resource_type.to_string(),
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rulesets_alone_count_as_protection() {
        // Rules returned for kexa-io/Kexa main by the `protected-main` ruleset.
        let rules = vec![
            json!({"type": "deletion"}),
            json!({"type": "non_fast_forward"}),
            json!({"type": "pull_request", "parameters": {
                "required_approving_review_count": 1,
                "dismiss_stale_reviews_on_push": true,
                "require_code_owner_review": true,
                "required_review_thread_resolution": true
            }}),
        ];
        let p = effective_branch_protection(None, &rules);
        assert_eq!(p["enabled"], true);
        assert_eq!(p["source"], "rulesets");
        assert_eq!(p["allow_deletions"], false);
        assert_eq!(p["allow_force_pushes"], false);
        assert_eq!(p["required_pull_request_reviews"]["enabled"], true);
        assert_eq!(
            p["required_pull_request_reviews"]["required_approving_review_count"],
            1
        );
        assert_eq!(
            p["required_pull_request_reviews"]["dismiss_stale_reviews"],
            true
        );
        assert_eq!(p["required_conversation_resolution"], true);
        assert_eq!(p["required_signatures"], false);
        assert_eq!(p["required_status_checks"]["strict"], false);
    }

    #[test]
    fn no_protection_at_all() {
        let p = effective_branch_protection(None, &[]);
        assert_eq!(p["enabled"], false);
        assert_eq!(p["source"], "none");
        assert_eq!(p["allow_force_pushes"], true);
        assert_eq!(p["allow_deletions"], true);
        assert_eq!(p["required_pull_request_reviews"]["enabled"], false);
    }

    #[test]
    fn classic_and_rulesets_merge() {
        let classic = json!({
            "required_pull_request_reviews": {"required_approving_review_count": 2},
            "allow_force_pushes": {"enabled": true},
            "allow_deletions": {"enabled": false},
            "enforce_admins": {"enabled": true}
        });
        let rules = vec![
            json!({"type": "non_fast_forward"}),
            json!({"type": "required_status_checks",
                   "parameters": {"strict_required_status_checks_policy": true}}),
            json!({"type": "required_signatures"}),
            json!({"type": "pull_request",
                   "parameters": {"required_approving_review_count": 1}}),
        ];
        let p = effective_branch_protection(Some(&classic), &rules);
        assert_eq!(p["source"], "branch_protection+rulesets");
        assert_eq!(p["allow_force_pushes"], false);
        assert_eq!(p["required_status_checks"]["strict"], true);
        assert_eq!(p["required_signatures"], true);
        assert_eq!(
            p["required_pull_request_reviews"]["required_approving_review_count"],
            2
        );
        assert_eq!(p["enforce_admins"], true);
    }

    #[test]
    fn security_fixes_body() {
        assert!(security_fixes_active(
            &json!({"enabled": true, "paused": false})
        ));
        assert!(!security_fixes_active(
            &json!({"enabled": true, "paused": true})
        ));
        assert!(!security_fixes_active(
            &json!({"enabled": false, "paused": false})
        ));
        assert!(!security_fixes_active(&json!({})));
    }

    #[test]
    fn advanced_security_off_is_not_a_read_error() {
        assert!(feature_unavailable(
            r#"{"message":"Advanced Security must be enabled for this repository to use code scanning.","status":"403"}"#
        ));
        assert!(!feature_unavailable(
            r#"{"message":"Resource not accessible by integration","status":"403"}"#
        ));
    }

    #[test]
    fn link_header_next() {
        let h = r#"<https://api.github.com/x?after=abc>; rel="next", <https://api.github.com/x?before=z>; rel="prev""#;
        assert_eq!(
            next_link(h).as_deref(),
            Some("https://api.github.com/x?after=abc")
        );
        assert_eq!(
            next_link(r#"<https://api.github.com/x?before=z>; rel="prev""#),
            None
        );
    }
}
