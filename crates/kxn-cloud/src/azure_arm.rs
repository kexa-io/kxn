use anyhow::{Context, Result};
use serde_json::Value;

/// Fetch a resource from Azure Resource Manager REST API.
///
/// `resource_uri` is the ARM path, e.g.:
/// `/subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.Compute/virtualMachines/{vm}`
///
/// Credentials are read from env: AZURE_TENANT_ID, AZURE_CLIENT_ID, AZURE_CLIENT_SECRET
pub async fn fetch_resource(resource_uri: &str) -> Result<Value> {
    let mut resource = arm_get_json(resource_uri, infer_api_version(resource_uri)).await?;
    normalize_for_rules(&mut resource);
    Ok(resource)
}

/// GET an ARM path and return the parsed body, or fail.
///
/// Shared by the resource read and by the sub-resource endpoints (pricings,
/// diagnostic settings, VM extensions, server parameters) so that they all
/// inherit the same host check, the same token cache and the same API-version
/// self-heal instead of each guessing a version that ARM may reject outright.
async fn arm_get_json(resource_uri: &str, preferred_api_version: &str) -> Result<Value> {
    let token = get_arm_token().await?;
    let mut api_version = preferred_api_version.to_string();

    let (mut status, mut text) = arm_get_raw(resource_uri, &api_version, &token).await?;

    // Self-heal: the inferred (or fallback) API version may not apply to this
    // resource type. ARM lists the supported versions in the 400 body — retry
    // once with the latest stable one.
    if !status.is_success() {
        if let Some(ver) = parse_supported_api_version(&text) {
            if ver != api_version {
                api_version = ver;
                let (s, t) = arm_get_raw(resource_uri, &api_version, &token).await?;
                status = s;
                text = t;
            }
        }
    }

    if !status.is_success() {
        anyhow::bail!("Azure ARM GET failed ({}) for {}: {}", status, resource_uri, text);
    }

    serde_json::from_str(&text).context("Failed to parse Azure ARM response")
}

/// Build the ARM URL for a resource id, and refuse any id that moves the
/// request off Azure.
///
/// The id is not always ours: the webhook server feeds `data.resourceUri`
/// straight from an HTTP request body. Concatenating it onto the base URL let a
/// caller send the request — and the `Authorization: Bearer` header with the
/// ARM token in it — anywhere: `@attacker.tld/x` turns `management.azure.com`
/// into userinfo, `.attacker.tld/x` extends the hostname. Parsing the result
/// and checking the host closes the whole class, whatever the trick.
fn arm_url(resource_uri: &str, api_version: &str) -> Result<String> {
    let url = format!(
        "https://management.azure.com{}?api-version={}",
        resource_uri, api_version
    );
    let parsed = url::Url::parse(&url)
        .with_context(|| format!("invalid Azure resource id: {}", resource_uri))?;
    if parsed.host_str() != Some("management.azure.com") || !parsed.username().is_empty() {
        anyhow::bail!(
            "refusing an Azure resource id that redirects the request to {}",
            parsed.host_str().unwrap_or("(no host)")
        );
    }
    Ok(url)
}

/// Perform a raw ARM GET and return the status and body text without failing on
/// non-success status, so the caller can inspect the error body.
async fn arm_get_raw(
    resource_uri: &str,
    api_version: &str,
    token: &str,
) -> Result<(reqwest::StatusCode, String)> {
    let url = arm_url(resource_uri, api_version)?;
    let client = crate::http::shared_client();
    let resp = client
        .get(&url)
        .header("Authorization", format!("Bearer {}", token))
        .send()
        .await
        .context("Azure ARM request failed")?;
    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    Ok((status, text))
}

/// Parse the latest stable API version from an ARM `NoRegisteredProviderFound`
/// error body, which lists `The supported api-versions are '2017-03-01, ...'`.
/// Preview/alpha versions are ignored so we retry with a GA version.
fn parse_supported_api_version(body: &str) -> Option<String> {
    let marker = "supported api-versions are";
    let after = &body[body.find(marker)? + marker.len()..];
    let start = after.find('\'')? + 1;
    let end = after[start..].find('\'')?;
    after[start..start + end]
        .split(',')
        .map(|s| s.trim())
        .filter(|s| !s.is_empty() && !s.contains("preview") && !s.contains("alpha"))
        .max()
        .map(|s| s.to_string())
}

/// Inject Terraform-style flat fields alongside the ARM JSON so that CIS rules
/// written for the Terraform provider can evaluate ARM REST API responses.
pub fn normalize_for_rules(resource: &mut Value) {
    let arm_type = resource
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_lowercase();

    if arm_type.contains("microsoft.storage/storageaccounts") {
        normalize_storage_account(resource);
    } else if arm_type.contains("microsoft.keyvault/vaults") {
        normalize_key_vault(resource);
    } else if arm_type.contains("microsoft.network/networksecuritygroups") {
        normalize_nsg(resource);
    } else if arm_type.contains("microsoft.compute/virtualmachines") {
        normalize_vm(resource);
    } else if arm_type.contains("microsoft.compute/disks") {
        normalize_disk(resource);
    } else if arm_type.contains("microsoft.containerregistry/registries") {
        normalize_container_registry(resource);
    } else if arm_type.contains("microsoft.operationalinsights/workspaces") {
        normalize_log_analytics_workspace(resource);
    }
}

/// ARM reports `publicNetworkAccess` as the string "Enabled"/"Disabled" where
/// the rules — written against Terraform's azurerm schema — read a boolean.
fn normalize_container_registry(r: &mut Value) {
    let p = r.get("properties").cloned().unwrap_or(Value::Null);
    set_if_present(r, "admin_enabled", p.get("adminUserEnabled"));
    set_if_present(r, "anonymous_pull_enabled", p.get("anonymousPullEnabled"));
    if let Some(access) = p.get("publicNetworkAccess").and_then(|v| v.as_str()) {
        set(r, "public_network_access_enabled", Value::Bool(access.eq_ignore_ascii_case("enabled")));
    }
}

fn normalize_log_analytics_workspace(r: &mut Value) {
    let p = r.get("properties").cloned().unwrap_or(Value::Null);
    set_if_present(r, "retention_in_days", p.get("retentionInDays"));
}

/// A Defender for Cloud plan, as CIS 2.1 reads it: `tier` is Free or Standard.
///
/// Returns false when the plan carries no `pricingTier`, so the caller drops it
/// rather than letting the engine read a missing property as "not Standard".
pub fn normalize_security_pricing(r: &mut Value) -> bool {
    let tier = r.pointer("/properties/pricingTier").cloned();
    match tier {
        Some(Value::String(t)) => {
            set(r, "tier", Value::String(t));
            // Plan components (agentless scanning, file integrity monitoring,
            // …) as a name → enabled map, for CIS 8.1.3.x.
            let mut ext = serde_json::Map::new();
            for e in r.pointer("/properties/extensions").and_then(|e| e.as_array()).cloned().unwrap_or_default() {
                if let Some(name) = e.get("name").and_then(|n| n.as_str()) {
                    let on = e.get("isEnabled").and_then(|v| v.as_str()).is_some_and(|v| v.eq_ignore_ascii_case("true"));
                    ext.insert(name.to_string(), Value::Bool(on));
                }
            }
            set(r, "extensions", Value::Object(ext));
            true
        }
        _ => false,
    }
}

/// A diagnostic setting, as CIS 5.1 reads it.
///
/// `enabled_log` is a joined list of the categories the setting actually
/// captures, and the rule asks for it to differ from the empty string. It has
/// to be a scalar: the engine compares strictly, so a JSON array — even an
/// empty one — is never equal to "" and a setting capturing nothing would be
/// declared compliant. A category group ("allLogs") is a category here; Azure
/// writes one or the other, never both.
///
/// Unlike a Key Vault flag, an absent `logs` is not Azure declining to answer:
/// the list *is* the setting's definition, and this GET returns it whole.
/// Refusing the object would hide a metrics-only setting, which is exactly the
/// case CIS 5.1 is about.
pub fn normalize_diagnostic_setting(r: &mut Value) -> bool {
    let Some(p) = r.get("properties").cloned() else {
        return false;
    };
    let enabled: Vec<String> = p
        .get("logs")
        .and_then(|l| l.as_array())
        .map(|logs| {
            logs.iter()
                .filter(|log| log.get("enabled").and_then(|e| e.as_bool()) == Some(true))
                .filter_map(|log| {
                    log.get("category")
                        .or_else(|| log.get("categoryGroup"))
                        .and_then(|c| c.as_str())
                        .map(String::from)
                })
                .collect()
        })
        .unwrap_or_default();
    set(r, "enabled_log", Value::String(enabled.join(",")));
    true
}

/// CIS 7.5 reads `extensions` and asks for it to be empty.
///
/// Same scalar constraint as `enabled_log`: an empty array would compare
/// unequal to "" and pass every VM. The list endpoint answering 200 is the
/// answer — an empty collection means the VM carries no extension — so the
/// caller only skips a VM when the call itself failed.
pub fn set_vm_extensions(r: &mut Value, extensions: &[Value]) {
    let names: Vec<String> = extensions
        .iter()
        .filter_map(|e| e.get("name").and_then(|n| n.as_str()).map(String::from))
        .collect();
    set(r, "extensions", Value::String(names.join(",")));
}

/// CIS 4.4.1 reads `ssl_enforcement_enabled`, the Single Server property.
///
/// A flexible server has no such property: the same control is the engine
/// parameter `require_secure_transport`, whose value is ON or OFF. Returns
/// false when the parameter read brought back neither, so the server is dropped
/// instead of being reported as not enforcing SSL.
pub fn set_mysql_ssl_enforcement(r: &mut Value, configuration: &Value) -> bool {
    let value = configuration
        .pointer("/properties/value")
        .or_else(|| configuration.pointer("/properties/currentValue"))
        .and_then(|v| v.as_str());
    match value {
        Some(v) if v.eq_ignore_ascii_case("on") => {
            set(r, "ssl_enforcement_enabled", Value::Bool(true));
            true
        }
        Some(v) if v.eq_ignore_ascii_case("off") => {
            set(r, "ssl_enforcement_enabled", Value::Bool(false));
            true
        }
        _ => false,
    }
}

fn normalize_storage_account(r: &mut Value) {
    let p = r.get("properties").cloned().unwrap_or(Value::Null);

    set(r, "enable_https_traffic_only",
        p.get("supportsHttpsTrafficOnly").cloned().unwrap_or(Value::Bool(false)));
    set(r, "allow_blob_public_access",
        p.get("allowBlobPublicAccess").cloned().unwrap_or(Value::Bool(true)));
    set(r, "min_tls_version",
        p.get("minimumTlsVersion").cloned().unwrap_or(Value::Null));
    set(r, "infrastructure_encryption_enabled",
        p.pointer("/encryption/requireInfrastructureEncryption")
            .cloned().unwrap_or(Value::Bool(false)));
    // network_rules.default_action
    let default_action = p
        .pointer("/networkAcls/defaultAction")
        .and_then(|v| v.as_str())
        .unwrap_or("Allow")
        .to_string();
    if let Some(obj) = r.as_object_mut() {
        obj.entry("network_rules")
            .or_insert_with(|| serde_json::json!({}))
            .as_object_mut()
            .unwrap()
            .insert("default_action".to_string(), Value::String(default_action));
    }
}

/// ARM omits `enableSoftDelete` and `enablePurgeProtection` on vaults where
/// they were never set explicitly — verified on a live subscription, where the
/// REST API, `az keyvault show` and `az keyvault list` all return null for all
/// three vaults, on every API version. Absent is therefore *unknown*, not
/// false: soft delete is on by default for new vaults and cannot be turned off
/// once on, yet legacy vaults exist without it. Fabricating `false` reported
/// every modern vault as violating CIS 8.4; fabricating `true` would hide the
/// legacy ones. So the field is simply left out when Azure does not answer.
fn normalize_key_vault(r: &mut Value) {
    let p = r.get("properties").cloned().unwrap_or(Value::Null);

    set_if_present(r, "soft_delete_enabled", p.get("enableSoftDelete"));
    set_if_present(r, "purge_protection_enabled", p.get("enablePurgeProtection"));
    set_if_present(r, "enable_rbac", p.get("enableRbacAuthorization"));
    if let Some(access) = p.get("publicNetworkAccess").and_then(|v| v.as_str()) {
        set(r, "public_network_access_enabled", Value::Bool(!access.eq_ignore_ascii_case("disabled")));
    }
}

/// Copy a value across only when the API actually returned it. A normalizer
/// that substitutes a default turns "Azure did not say" into a verdict.
fn set_if_present(r: &mut Value, key: &str, value: Option<&Value>) {
    if let Some(v) = value {
        if !v.is_null() {
            set(r, key, v.clone());
        }
    }
}

fn normalize_nsg(r: &mut Value) {
    let rules = r.pointer("/properties/securityRules").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    if let Value::Object(exposure) = crate::azure_cis::nsg_exposure(&rules) {
        for (k, v) in exposure {
            set(r, &k, v);
        }
    }
    // Map properties.securityRules → security_rules array
    if let Some(rules) = r.pointer("/properties/securityRules") {
        if let Value::Array(rules_arr) = rules.clone() {
            let mapped: Vec<Value> = rules_arr.iter().map(|rule| {
                let props = rule.get("properties").cloned().unwrap_or(Value::Null);
                serde_json::json!({
                    "name": rule.get("name"),
                    "access": props.get("access"),
                    "direction": props.get("direction"),
                    "source_address_prefix": props.get("sourceAddressPrefix"),
                    "destination_port_range": props.get("destinationPortRange"),
                    "protocol": props.get("protocol"),
                    "priority": props.get("priority"),
                })
            }).collect();
            set(r, "security_rules", Value::Array(mapped));
        }
    }
}

/// `extensions` is deliberately not set here: it is not in the VM payload at
/// all (the former `properties.extensionProfiles` read was of a field ARM does
/// not return, so it fabricated an empty list for every VM). It comes from
/// `list_vm_extensions`.
///
/// `managed_disk` carries the disk id rather than a boolean: the rule wants it
/// to differ from the empty string, and `false` differs from "" just as well as
/// an id does — an unmanaged VM would have passed. Left out when `osDisk` has
/// no `managedDisk`, which the engine then reads as the empty string.
fn normalize_vm(r: &mut Value) {
    let managed_disk = r
        .pointer("/properties/storageProfile/osDisk/managedDisk/id")
        .cloned();
    if let Some(id) = managed_disk {
        if let Some(obj) = r.as_object_mut() {
            obj.insert(
                "storage_profile".to_string(),
                serde_json::json!({ "os_disk": { "managed_disk": id } }),
            );
        }
    }
}

fn normalize_disk(r: &mut Value) {
    set(r, "managed_by",
        r.get("managedBy").cloned().unwrap_or(Value::String(String::new())));
    let enc_enabled = r
        .pointer("/properties/encryptionSettingsCollection/enabled")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if let Some(obj) = r.as_object_mut() {
        obj.entry("encryption_settings")
            .or_insert_with(|| serde_json::json!({}))
            .as_object_mut()
            .unwrap()
            .insert("enabled".to_string(), Value::Bool(enc_enabled));
    }
}

fn set(resource: &mut Value, key: &str, value: Value) {
    if let Some(obj) = resource.as_object_mut() {
        obj.insert(key.to_string(), value);
    }
}

/// Discover every ARM resource type registered in a subscription via the
/// `/providers` endpoint. Returns a flat list of `Namespace/Type` strings
/// (e.g. `Microsoft.Compute/virtualMachines`) ready to feed into the
/// `azurerm_resources` Terraform data source's `type` filter.
///
/// Skips types that ARM tags as `none` for read (singletons, deprecated,
/// preview-only) so the caller only sees enumerable types.
pub async fn list_resource_types(subscription_id: &str) -> Result<Vec<String>> {
    let token = get_arm_token().await?;
    let url = format!(
        "https://management.azure.com/subscriptions/{}/providers?api-version=2021-04-01",
        subscription_id
    );
    let client = crate::http::shared_client();
    let resp = client
        .get(&url)
        .header("Authorization", format!("Bearer {}", token))
        .send()
        .await
        .context("Azure ARM /providers request failed")?;
    if !resp.status().is_success() {
        let s = resp.status();
        let t = resp.text().await.unwrap_or_default();
        anyhow::bail!("Azure ARM /providers GET failed ({}): {}", s, t);
    }
    let json: Value = resp.json().await.context("parse /providers response")?;
    let mut out = Vec::new();
    if let Some(arr) = json.get("value").and_then(|v| v.as_array()) {
        for ns in arr {
            // Only registered providers — skip NotRegistered to avoid
            // querying types you can't actually use.
            if ns.get("registrationState").and_then(|v| v.as_str()) != Some("Registered") {
                continue;
            }
            let namespace = ns.get("namespace").and_then(|v| v.as_str()).unwrap_or("");
            if namespace.is_empty() {
                continue;
            }
            if let Some(rts) = ns.get("resourceTypes").and_then(|v| v.as_array()) {
                for rt in rts {
                    let rt_name = rt.get("resourceType").and_then(|v| v.as_str()).unwrap_or("");
                    if rt_name.is_empty() || rt_name.contains('/') {
                        // Skip child types like vaults/secrets — they need a
                        // parent name and azurerm_resources can't list them.
                        continue;
                    }
                    out.push(format!("{}/{}", namespace, rt_name));
                }
            }
        }
    }
    Ok(out)
}

/// List every resource instance in a subscription via the ARM
/// `/subscriptions/{sub}/resources` endpoint.
///
/// Unlike `list_resource_types` (which only returns the available *types*) or
/// the `azurerm_resources` Terraform data source (one call per type), this is a
/// single paginated call that returns every resource with its summary fields
/// (`id`, `name`, `type`, `location`, `tags`). It does NOT include the detailed
/// `properties` bag — call `fetch_resource` per id for that.
pub async fn list_resources(subscription_id: &str) -> Result<Vec<Value>> {
    let token = get_arm_token().await?;
    let client = crate::http::shared_client();

    let mut url = format!(
        "https://management.azure.com/subscriptions/{}/resources?api-version=2021-04-01",
        subscription_id
    );
    let mut out = Vec::new();

    // Follow `nextLink` until the subscription's resource pages are exhausted.
    loop {
        let resp = client
            .get(&url)
            .header("Authorization", format!("Bearer {}", token))
            .send()
            .await
            .context("Azure ARM /resources request failed")?;

        if !resp.status().is_success() {
            let s = resp.status();
            let t = resp.text().await.unwrap_or_default();
            anyhow::bail!("Azure ARM /resources GET failed ({}): {}", s, t);
        }

        let json: Value = resp.json().await.context("parse /resources response")?;
        if let Some(arr) = json.get("value").and_then(|v| v.as_array()) {
            out.extend(arr.iter().cloned());
        }

        match json.get("nextLink").and_then(|v| v.as_str()) {
            Some(next) if !next.is_empty() => url = next.to_string(),
            _ => break,
        }
    }

    Ok(out)
}

/// Defender for Cloud plans of a subscription.
///
/// These are not in `/resources`: a pricing is a per-plan singleton under the
/// subscription, so the generic inventory walk can never reach it and it needs
/// its own call.
pub async fn list_security_pricings(subscription_id: &str) -> Result<Vec<Value>> {
    let uri = format!("/subscriptions/{}/providers/Microsoft.Security/pricings", subscription_id);
    let body = arm_get_json(&uri, "2024-01-01").await?;
    Ok(collection_items(&body))
}

/// Diagnostic settings attached to one scope — a subscription id or any
/// resource id.
///
/// Only the preview API version exposes `categoryGroup` (the "allLogs" form the
/// portal writes today); there is no GA version of this endpoint.
pub async fn list_diagnostic_settings(scope_uri: &str) -> Result<Vec<Value>> {
    let uri = format!("{}/providers/Microsoft.Insights/diagnosticSettings", scope_uri);
    let body = arm_get_json(&uri, "2021-05-01-preview").await?;
    Ok(collection_items(&body))
}

/// GET any ARM path with a given API version (the version self-heals as for
/// every other read) and return the body.
pub async fn get_json(resource_uri: &str, api_version: &str) -> Result<Value> {
    arm_get_json(resource_uri, api_version).await
}

/// Items of an ARM collection, following `nextLink`.
pub async fn list_collection(resource_uri: &str, api_version: &str) -> Result<Vec<Value>> {
    let mut body = arm_get_json(resource_uri, api_version).await?;
    let mut out = collection_items(&body);
    let token = get_arm_token().await?;
    let client = crate::http::shared_client();
    while let Some(next) = body.get("nextLink").and_then(|n| n.as_str()).map(String::from) {
        // nextLink is absolute; it must still point at ARM.
        let parsed = url::Url::parse(&next).context("invalid nextLink")?;
        if parsed.host_str() != Some("management.azure.com") {
            anyhow::bail!("refusing a nextLink off management.azure.com");
        }
        let resp = client
            .get(&next)
            .header("Authorization", format!("Bearer {}", token))
            .send()
            .await
            .context("Azure ARM nextLink request failed")?;
        if !resp.status().is_success() {
            let s = resp.status();
            anyhow::bail!("Azure ARM nextLink GET failed ({}): {}", s, resp.text().await.unwrap_or_default());
        }
        body = resp.json().await.context("parse nextLink page")?;
        out.extend(collection_items(&body));
    }
    Ok(out)
}

/// Run an Azure Resource Graph query over one subscription and return every
/// row, following `$skipToken`.
///
/// Resource Graph throttles per user (15 requests per 5 seconds by default):
/// a 429 waits for the window Azure names in `Retry-After` or
/// `x-ms-user-quota-resets-after`, then retries.
pub async fn resource_graph_query(subscription_id: &str, query: &str) -> Result<Vec<Value>> {
    let token = get_arm_token().await?;
    let client = crate::http::shared_client();
    let url = "https://management.azure.com/providers/Microsoft.ResourceGraph/resources?api-version=2022-10-01";
    let mut out = Vec::new();
    let mut skip_token: Option<String> = None;
    let mut throttled = 0u32;
    loop {
        let mut options = serde_json::json!({ "resultFormat": "objectArray", "$top": 1000 });
        if let Some(t) = &skip_token {
            options["$skipToken"] = Value::String(t.clone());
        }
        let body = serde_json::json!({
            "subscriptions": [subscription_id],
            "query": query,
            "options": options,
        });
        let resp = client
            .post(url)
            .header("Authorization", format!("Bearer {}", token))
            .json(&body)
            .send()
            .await
            .context("Azure Resource Graph request failed")?;
        if resp.status().as_u16() == 429 && throttled < 6 {
            throttled += 1;
            let wait = resp
                .headers()
                .get("retry-after")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(5 * throttled as u64);
            tracing::info!(wait, "Azure Resource Graph throttled, waiting");
            tokio::time::sleep(std::time::Duration::from_secs(wait.min(60))).await;
            continue;
        }
        if !resp.status().is_success() {
            let s = resp.status();
            anyhow::bail!("Azure Resource Graph query failed ({}): {}", s, resp.text().await.unwrap_or_default());
        }
        let page: Value = resp.json().await.context("parse Resource Graph response")?;
        if let Some(rows) = page.get("data").and_then(|d| d.as_array()) {
            out.extend(rows.iter().cloned());
        }
        match page.get("$skipToken").and_then(|t| t.as_str()) {
            Some(t) if !t.is_empty() => skip_token = Some(t.to_string()),
            _ => break,
        }
    }
    Ok(out)
}

/// Extensions installed on one VM.
///
/// The VM read does not carry them: `properties` has no extension list, so the
/// only way to answer CIS 7.5 is this child collection.
pub async fn list_vm_extensions(vm_id: &str) -> Result<Vec<Value>> {
    let body = arm_get_json(&format!("{}/extensions", vm_id), "2024-07-01").await?;
    Ok(collection_items(&body))
}

/// One server parameter of a flexible server (MySQL or PostgreSQL).
///
/// Flexible servers moved the knobs Single Server exposed as ARM properties
/// into the engine's own parameters, which live in this child resource.
pub async fn fetch_server_configuration(server_id: &str, parameter: &str) -> Result<Value> {
    let uri = format!("{}/configurations/{}", server_id, parameter);
    arm_get_json(&uri, "2023-12-30").await
}

/// Items of an ARM collection response.
///
/// A 200 with no `value` is the documented shape for an empty child collection
/// (the VM extensions list returns `{}`), so it means "none", not "unknown".
fn collection_items(body: &Value) -> Vec<Value> {
    body.get("value")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default()
}

/// Map an ARM `Namespace/Type` to the azurerm Terraform data source that reads a
/// single instance of it by `name` + `resource_group_name`.
///
/// This is the *only* Azure mapping kxn maintains: a name table, not a field
/// table. The Terraform provider produces every `azurerm_*` field itself, so
/// there is no per-resource normalization to keep in sync — unlike a hand-rolled
/// ARM-to-Terraform field translation. Only types that carry compliance rules
/// need an entry; unmapped types are skipped during a by-name gather.
pub fn terraform_type_for_arm(arm_type: &str) -> Option<&'static str> {
    const MAP: &[(&str, &str)] = &[
        ("Microsoft.Storage/storageAccounts", "azurerm_storage_account"),
        ("Microsoft.KeyVault/vaults", "azurerm_key_vault"),
        ("Microsoft.Compute/disks", "azurerm_managed_disk"),
        ("Microsoft.Compute/virtualMachines", "azurerm_virtual_machine"),
        ("Microsoft.Network/networkSecurityGroups", "azurerm_network_security_group"),
        ("Microsoft.Network/virtualNetworks", "azurerm_virtual_network"),
        ("Microsoft.Network/publicIPAddresses", "azurerm_public_ip"),
        ("Microsoft.Network/loadBalancers", "azurerm_lb"),
        ("Microsoft.Network/networkInterfaces", "azurerm_network_interface"),
        ("Microsoft.Network/applicationGateways", "azurerm_application_gateway"),
        ("Microsoft.Network/azureFirewalls", "azurerm_firewall"),
        ("Microsoft.Sql/servers", "azurerm_mssql_server"),
        ("Microsoft.DBforMySQL/servers", "azurerm_mysql_server"),
        ("Microsoft.DBforPostgreSQL/servers", "azurerm_postgresql_server"),
        ("Microsoft.DocumentDB/databaseAccounts", "azurerm_cosmosdb_account"),
        ("Microsoft.Cache/Redis", "azurerm_redis_cache"),
        ("Microsoft.ContainerService/managedClusters", "azurerm_kubernetes_cluster"),
        ("Microsoft.ContainerRegistry/registries", "azurerm_container_registry"),
        ("Microsoft.Web/sites", "azurerm_app_service"),
        ("Microsoft.Web/serverfarms", "azurerm_app_service_plan"),
        ("Microsoft.OperationalInsights/workspaces", "azurerm_log_analytics_workspace"),
        ("Microsoft.ManagedIdentity/userAssignedIdentities", "azurerm_user_assigned_identity"),
        ("Microsoft.RecoveryServices/vaults", "azurerm_recovery_services_vault"),
        ("Microsoft.EventHub/namespaces", "azurerm_eventhub_namespace"),
        ("Microsoft.ServiceBus/namespaces", "azurerm_servicebus_namespace"),
        ("Microsoft.Search/searchServices", "azurerm_search_service"),
        ("Microsoft.ApiManagement/service", "azurerm_api_management"),
        ("Microsoft.Cdn/profiles", "azurerm_cdn_profile"),
        ("Microsoft.SignalRService/SignalR", "azurerm_signalr_service"),
        ("Microsoft.AppConfiguration/configurationStores", "azurerm_app_configuration"),
    ];
    MAP.iter()
        .find(|(arm, _)| arm.eq_ignore_ascii_case(arm_type))
        .map(|(_, tf)| *tf)
}

/// Extract the resource group segment from an ARM resource id
/// (`/subscriptions/{sub}/resourceGroups/{rg}/providers/...`).
pub fn resource_group_from_id(id: &str) -> Option<String> {
    let marker = "/resourcegroups/";
    let lower = id.to_lowercase();
    let start = lower.find(marker)? + marker.len();
    let rest = &id[start..];
    let end = rest.find('/').unwrap_or(rest.len());
    let rg = &rest[..end];
    if rg.is_empty() {
        None
    } else {
        Some(rg.to_string())
    }
}

/// A subscription accessible to the current credential.
#[derive(Debug, Clone)]
pub struct Subscription {
    /// The subscription GUID.
    pub subscription_id: String,
    /// The human-readable subscription name.
    pub display_name: String,
}

/// List the subscriptions the current credential can access.
///
/// Only `Enabled` subscriptions are returned; disabled/expired ones are skipped
/// since they cannot be scanned. Used by `kxn graph` to fan out over every
/// subscription when no explicit `subscription_id` is given.
pub async fn list_subscriptions() -> Result<Vec<Subscription>> {
    let token = get_arm_token().await?;
    let client = crate::http::shared_client();

    let mut url = "https://management.azure.com/subscriptions?api-version=2022-12-01".to_string();
    let mut out = Vec::new();

    loop {
        let resp = client
            .get(&url)
            .header("Authorization", format!("Bearer {}", token))
            .send()
            .await
            .context("Azure ARM /subscriptions request failed")?;

        if !resp.status().is_success() {
            let s = resp.status();
            let t = resp.text().await.unwrap_or_default();
            anyhow::bail!("Azure ARM /subscriptions GET failed ({}): {}", s, t);
        }

        let json: Value = resp.json().await.context("parse /subscriptions response")?;
        if let Some(arr) = json.get("value").and_then(|v| v.as_array()) {
            for s in arr {
                let enabled = s
                    .get("state")
                    .and_then(|v| v.as_str())
                    .is_some_and(|st| st.eq_ignore_ascii_case("Enabled"));
                if !enabled {
                    continue;
                }
                if let Some(id) = s.get("subscriptionId").and_then(|v| v.as_str()) {
                    out.push(Subscription {
                        subscription_id: id.to_string(),
                        display_name: s
                            .get("displayName")
                            .and_then(|v| v.as_str())
                            .unwrap_or(id)
                            .to_string(),
                    });
                }
            }
        }

        match json.get("nextLink").and_then(|v| v.as_str()) {
            Some(next) if !next.is_empty() => url = next.to_string(),
            _ => break,
        }
    }

    Ok(out)
}

/// A directed relation discovered between two ARM resources.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ArmRelation {
    /// ARM id of the referenced resource (the edge target).
    pub target: String,
    /// Semantic kind of the relation, inferred from the JSON key holding the
    /// reference (e.g. `attached_to`, `connected_to`, `protected_by`).
    pub kind: String,
}

/// Extract cross-resource relations from a detailed ARM resource JSON.
///
/// Azure represents every reference to another resource as a nested object
/// `{ "id": "/subscriptions/.../<type>/<name>" }`. We recursively walk the JSON,
/// collect every such id, and infer the relation kind from the key under which
/// the reference sits. References to the resource itself or to its own
/// sub-components (ids that start with the resource's own id) are skipped, as
/// are duplicate `(target, kind)` pairs.
pub fn extract_relations(resource: &Value) -> Vec<ArmRelation> {
    let self_id = resource
        .get("id")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_lowercase();

    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    walk_relations(resource, "", &self_id, &mut out, &mut seen);
    out
}

/// Recursive helper for `extract_relations`. `key` is the JSON key under which
/// `node` currently sits (used to infer the relation kind).
fn walk_relations(
    node: &Value,
    key: &str,
    self_id: &str,
    out: &mut Vec<ArmRelation>,
    seen: &mut std::collections::HashSet<(String, String)>,
) {
    match node {
        Value::Object(map) => {
            // An object carrying an `id` that points to another ARM resource is
            // a reference. The enclosing `key` describes the relation.
            if let Some(id) = map.get("id").and_then(|v| v.as_str()) {
                if is_arm_resource_id(id) {
                    let lower = id.to_lowercase();
                    let is_self =
                        lower == self_id || lower.starts_with(&format!("{}/", self_id));
                    if !is_self {
                        let kind = relation_kind(key, id).to_string();
                        if seen.insert((lower, kind.clone())) {
                            out.push(ArmRelation {
                                target: id.to_string(),
                                kind,
                            });
                        }
                    }
                }
            }
            for (k, v) in map {
                walk_relations(v, k, self_id, out, seen);
            }
        }
        Value::Array(arr) => {
            for v in arr {
                // Keep the parent key for array elements so a reference inside
                // `networkInterfaces: [{id}]` is attributed to `networkInterfaces`.
                walk_relations(v, key, self_id, out, seen);
            }
        }
        _ => {}
    }
}

/// True if the string looks like an absolute ARM resource id.
fn is_arm_resource_id(s: &str) -> bool {
    let l = s.to_lowercase();
    l.starts_with("/subscriptions/") && l.contains("/providers/")
}

/// Infer the semantic relation kind for a reference.
///
/// The referenced resource's ARM **type** is the primary, documentation-based
/// signal: the same dependency (e.g. an NSG) can appear under many different
/// JSON keys, but its type is stable. We fall back to the JSON key, then to a
/// neutral `references`, so no edge is ever silently dropped.
fn relation_kind(key: &str, target_id: &str) -> &'static str {
    if let Some(kind) = kind_from_target_type(target_id) {
        return kind;
    }
    kind_from_key(key)
}

/// Map the ARM type of the referenced resource to a relation kind.
///
/// Each group lists the resource-type tokens (the `<type>` segment of an ARM id)
/// that carry a given relation semantics. The table is grounded in the full
/// Azure resource-type catalog (Azure/bicep-types-az): of ~1100 top-level types,
/// ~150 are meaningful reference targets and are classified here; everything
/// else returns `None` and falls back to a neutral kind. Groups are checked in
/// order, so the most specific semantics win. Matching is on whole path
/// segments to avoid substring false positives.
fn kind_from_target_type(target_id: &str) -> Option<&'static str> {
    /// (kind, resource-type tokens that map to it), checked in order.
    const GROUPS: &[(&str, &[&str])] = &[
        (
            "protected_by",
            &[
                "networksecuritygroups",
                "applicationsecuritygroups",
                "firewallpolicies",
                "azurefirewalls",
                "ddosprotectionplans",
                "ddoscustompolicies",
                "webapplicationfirewallpolicies",
                "serviceendpointpolicies",
                "securitypartnerproviders",
            ],
        ),
        (
            "routed_by",
            &["routetables", "routefilters", "routemaps", "routingintents"],
        ),
        ("attached_to", &["networkinterfaces", "virtualmachines"]),
        (
            "connected_to",
            &[
                "subnets",
                "virtualnetworks",
                "loadbalancers",
                "applicationgateways",
                "privateendpoints",
                "privatelinkservices",
                "natgateways",
                "virtualnetworkgateways",
                "localnetworkgateways",
                "expressroutecircuits",
                "expressroutegateways",
                "expressrouteports",
                "vpngateways",
                "p2svpngateways",
                "virtualhubs",
                "virtualwans",
                "vpnsites",
                "frontdoors",
                "trafficmanagerprofiles",
                "bastionhosts",
                "virtualnetworktaps",
                "networkprofiles",
                "connections",
                "peerings",
            ],
        ),
        ("uses_identity", &["userassignedidentities"]),
        (
            "monitored_by",
            &[
                "components",
                "workspaces",
                "actiongroups",
                "datacollectionrules",
                "datacollectionendpoints",
                "scheduledqueryrules",
                "metricalerts",
                "networkwatchers",
            ],
        ),
        (
            "hosted_on",
            &[
                "serverfarms",
                "managedenvironments",
                "managedclusters",
                "hostingenvironments",
            ],
        ),
        (
            "member_of",
            &[
                "availabilitysets",
                "virtualmachinescalesets",
                "proximityplacementgroups",
                "capacityreservationgroups",
                "dedicatedhostgroups",
                "hostgroups",
                "backendaddresspools",
            ],
        ),
        (
            "uses",
            &[
                "disks",
                "snapshots",
                "images",
                "galleries",
                "diskencryptionsets",
                "sshpublickeys",
                "diskaccesses",
                "storageaccounts",
                "registries",
                "vaults",
                "namespaces",
                "publicipaddresses",
                "publicipprefixes",
                "ipgroups",
                "customipprefixes",
                "dnszones",
                "privatednszones",
                "dnsresolvers",
                "configurationstores",
                "caches",
                "redis",
                "accounts",
                "certificates",
                "sslcertificates",
                "managedcertificates",
                "secrets",
                "keys",
                "profiles",
                "cdnendpoints",
                "searchservices",
                "signalr",
                "webpubsub",
                "eventhubs",
                "topics",
                "queues",
            ],
        ),
    ];

    let lower = target_id.to_lowercase();
    for (kind, tokens) in GROUPS {
        if tokens
            .iter()
            .any(|tok| lower.split('/').any(|seg| seg == *tok))
        {
            return Some(kind);
        }
    }
    None
}

/// Map the JSON key holding a reference to a relation kind, used when the
/// referenced type is unknown. Unknown keys fall back to a neutral `references`.
fn kind_from_key(key: &str) -> &'static str {
    match key.to_lowercase().as_str() {
        "networkinterfaces" | "networkinterface" | "virtualmachine" => "attached_to",
        "subnet" | "subnets" | "virtualnetwork" => "connected_to",
        "networksecuritygroup" => "protected_by",
        "publicipaddress" | "publicipaddresses" => "uses",
        "manageddisk" | "disk" | "disks" => "uses",
        "storageaccount" => "uses",
        "loadbalancerbackendaddresspools" | "backendaddresspool" => "member_of",
        _ => "references",
    }
}

/// Access token from the Azure CLI (`az account get-access-token`), used when
/// no service principal is configured. Shelling out is deliberate: reproducing
/// the CLI's token cache, device-code and refresh flows would be a large amount
/// of code for a convenience that only matters on a workstation.
async fn az_cli_token() -> Result<String> {
    // On Windows the Azure CLI is a script, which is only found by its full name.
    let output = tokio::process::Command::new(if cfg!(windows) { "az.cmd" } else { "az" })
        .args([
            "account",
            "get-access-token",
            "--resource",
            "https://management.azure.com",
            "--query",
            "accessToken",
            "-o",
            "tsv",
        ])
        .output()
        .await
        .context(
            "Azure credentials: set AZURE_ACCESS_TOKEN, or AZURE_CLIENT_ID/\
             AZURE_CLIENT_SECRET/AZURE_TENANT_ID, or log in with the Azure CLI",
        )?;

    if !output.status.success() {
        anyhow::bail!(
            "Azure credentials: no service principal in the environment and `az account \
             get-access-token` failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }

    let token = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if token.is_empty() {
        anyhow::bail!("Azure CLI returned an empty access token");
    }
    tracing::debug!("Azure: using the Azure CLI token (no service principal configured)");
    Ok(token)
}

/// ARM tokens live an hour; a scan asks for one per resource it details. Cache
/// it so a subscription with a few hundred resources does not re-run the whole
/// credential flow — which, with the Azure CLI fallback, means spawning `az`
/// once per resource.
static TOKEN_CACHE: std::sync::LazyLock<tokio::sync::Mutex<Option<(String, std::time::Instant)>>> =
    std::sync::LazyLock::new(|| tokio::sync::Mutex::new(None));

const TOKEN_TTL: std::time::Duration = std::time::Duration::from_secs(45 * 60);

/// Latest average of one Azure Monitor metric of a resource over the last
/// `timespan` (ISO 8601, e.g. `PT15M`), or `None` when it has no data.
pub async fn latest_metric(resource_id: &str, metric: &str, timespan: &str, interval: &str) -> Result<Option<f64>> {
    Ok(last_average(&metric_body(resource_id, metric, timespan, interval, "Average").await?))
}

/// Every point of one Azure Monitor metric of a resource. `timespan` is a
/// duration (`PT15M`) or `start/end`; `aggregation` a list such as
/// `Average,Maximum`, whose names are the fields of each point in lower case.
pub async fn metric_points(resource_id: &str, metric: &str, timespan: &str, interval: &str, aggregation: &str) -> Result<Vec<Value>> {
    let body = metric_body(resource_id, metric, timespan, interval, aggregation).await?;
    Ok(body["value"][0]["timeseries"][0]["data"].as_array().cloned().unwrap_or_default())
}

async fn metric_body(resource_id: &str, metric: &str, timespan: &str, interval: &str, aggregation: &str) -> Result<Value> {
    let token = get_arm_token().await?;
    let url = format!(
        "{}&metricnames={}&timespan={}&interval={}&aggregation={}",
        arm_url(&format!("{resource_id}/providers/Microsoft.Insights/metrics"), "2023-10-01")?,
        urlencoding::encode(metric),
        urlencoding::encode(timespan),
        urlencoding::encode(interval),
        urlencoding::encode(aggregation),
    );
    let resp = crate::http::shared_client()
        .get(&url)
        .header("Authorization", format!("Bearer {}", token))
        .send()
        .await
        .context("Azure Monitor request failed")?;
    let status = resp.status();
    let body: Value = resp.json().await.unwrap_or_default();
    if !status.is_success() {
        anyhow::bail!("Azure Monitor {} for {}: {}", status, resource_id, body["error"]["message"]);
    }
    Ok(body)
}

/// The newest non-empty `average` of an Azure Monitor metrics response.
fn last_average(body: &Value) -> Option<f64> {
    body["value"][0]["timeseries"][0]["data"]
        .as_array()?
        .iter()
        .rev()
        .find_map(|p| p["average"].as_f64())
}

async fn get_arm_token() -> Result<String> {
    let mut cache = TOKEN_CACHE.lock().await;
    if let Some((token, fetched_at)) = cache.as_ref() {
        if fetched_at.elapsed() < TOKEN_TTL {
            return Ok(token.clone());
        }
    }
    let token = fetch_arm_token().await?;
    *cache = Some((token.clone(), std::time::Instant::now()));
    Ok(token)
}

/// Credential sources, in order: an access token handed to us
/// (`AZURE_ACCESS_TOKEN`), a service principal (`AZURE_CLIENT_ID` /
/// `AZURE_CLIENT_SECRET` / `AZURE_TENANT_ID`, the OAuth2 client-credentials
/// flow for the management.azure.com scope), then whoever is logged in with
/// the Azure CLI.
async fn fetch_arm_token() -> Result<String> {
    if let Ok(token) = std::env::var("AZURE_ACCESS_TOKEN") {
        if !token.trim().is_empty() {
            return Ok(token);
        }
    }

    // Service principal — the credential a daemon or a container runs with.
    let sp = (
        std::env::var("AZURE_CLIENT_ID"),
        std::env::var("AZURE_CLIENT_SECRET"),
        std::env::var("AZURE_TENANT_ID"),
    );
    let (client_id, client_secret, tenant_id) = match sp {
        (Ok(id), Ok(secret), Ok(tenant)) => (id, secret, tenant),
        // No service principal configured: fall back to whoever is logged in
        // with the Azure CLI. That is the common case on a workstation, and it
        // is how a human tries kxn before provisioning anything.
        _ => return az_cli_token().await,
    };

    let token_url = format!(
        "https://login.microsoftonline.com/{}/oauth2/v2.0/token",
        tenant_id
    );

    let client = crate::http::shared_client();
    let resp = client
        .post(&token_url)
        .form(&[
            ("grant_type", "client_credentials"),
            ("client_id", client_id.as_str()),
            ("client_secret", client_secret.as_str()),
            ("scope", "https://management.azure.com/.default"),
        ])
        .send()
        .await
        .context("Azure OAuth2 token request failed")?
        .json::<Value>()
        .await?;

    resp["access_token"]
        .as_str()
        .map(|s| s.to_string())
        .context("no access_token in Azure OAuth response")
}

/// Map an ARM resource URI to its stable API version.
///
/// Successive branches intentionally return identical version strings so each
/// resource type stays addressable as its own row when the version table is
/// updated piecewise. Collapsing them with `||` would couple unrelated bumps.
#[allow(clippy::if_same_then_else)]
pub fn infer_api_version(resource_uri: &str) -> &'static str {
    let u = resource_uri.to_lowercase();
    if u.contains("microsoft.compute/virtualmachines/") && !u.contains("/extensions") {
        "2023-09-01"
    } else if u.contains("microsoft.compute/virtualmachines") {
        "2023-09-01"
    } else if u.contains("microsoft.compute/disks") {
        "2023-10-02"
    } else if u.contains("microsoft.network/networksecuritygroups") {
        "2023-09-01"
    } else if u.contains("microsoft.network/virtualnetworks") {
        "2023-09-01"
    } else if u.contains("microsoft.network/publicipaddresses") {
        "2023-09-01"
    } else if u.contains("microsoft.network/loadbalancers") {
        "2023-09-01"
    } else if u.contains("microsoft.storage/storageaccounts") {
        "2023-01-01"
    } else if u.contains("microsoft.keyvault/vaults") {
        "2023-07-01"
    } else if u.contains("microsoft.sql/servers/databases") {
        "2023-05-01-preview"
    } else if u.contains("microsoft.sql/servers") {
        "2023-05-01-preview"
    } else if u.contains("microsoft.dbformysql/flexibleservers") {
        "2023-12-30"
    } else if u.contains("microsoft.web/sites") {
        "2023-01-01"
    } else if u.contains("microsoft.containerservice/managedclusters") {
        "2024-01-01"
    } else if u.contains("microsoft.authorization/roleassignments") {
        "2022-04-01"
    } else if u.contains("microsoft.resources/resourcegroups") {
        "2023-07-01"
    } else if u.contains("microsoft.insights") {
        "2023-01-01"
    } else {
        "2021-04-01"
    }
}

#[cfg(test)]
mod url_tests {
    use super::*;

    #[test]
    fn azure_monitor_takes_the_newest_average() {
        let body = serde_json::json!({"value":[{"timeseries":[{"data":[
            {"timeStamp":"t1","average":12.5},{"timeStamp":"t2","average":7.0},{"timeStamp":"t3"}
        ]}]}]});
        assert_eq!(last_average(&body), Some(7.0));
        assert_eq!(last_average(&serde_json::json!({"value":[]})), None);
    }

    #[test]
    fn accepts_a_real_resource_id() {
        let url = arm_url(
            "/subscriptions/abc/resourceGroups/rg/providers/Microsoft.KeyVault/vaults/v",
            "2023-07-01",
        )
        .unwrap();
        assert!(url.starts_with("https://management.azure.com/subscriptions/abc/"));
    }

    /// `@` turns the base host into userinfo and the rest into the real host —
    /// the ARM bearer token would be handed to whoever owns it.
    #[test]
    fn refuses_a_userinfo_takeover() {
        let err = arm_url("@attacker.tld/x", "2023-07-01").unwrap_err().to_string();
        assert!(err.contains("attacker.tld"), "got: {err}");
    }

    /// A leading dot extends the hostname instead of replacing it.
    #[test]
    fn refuses_a_suffixed_hostname() {
        assert!(arm_url(".attacker.tld/x", "2023-07-01").is_err());
    }

    /// A protocol-relative path stays on Azure — it is a path, not a host, and
    /// must keep working.
    #[test]
    fn a_double_slash_path_is_still_azure() {
        let url = arm_url("//subscriptions/abc", "2023-07-01").unwrap();
        assert!(url.starts_with("https://management.azure.com//subscriptions/abc"));
    }
}
