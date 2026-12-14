//! VPC networking, through the EC2 Query API: VPCs and their flow logs,
//! security groups, network ACLs, subnets, peering connections and VPC
//! endpoints.
//!
//! Exposure is computed here rather than in the rules, because "is port 22
//! reachable from the Internet" depends on protocol `-1` (all traffic, which
//! carries no port at all), on port *ranges*, and for NACLs on the order of the
//! entries. The rules then test a list of open ports, which reads the same
//! whatever the rule looked like on the wire.
//!
//! API reference: <https://docs.aws.amazon.com/AWSEC2/latest/APIReference/>.

use std::collections::{HashMap, HashSet};

use super::ec2::{name_or, text};
use super::prelude::*;
use super::scan_helpers::{parse_policy, policy_allows_everyone};

pub(super) const OBJECTS: &[AwsObject] = &[
    AwsObject::native("vpc", |p, _| Box::pin(p.gather_vpcs())),
    AwsObject::native("security_group", |p, _| {
        Box::pin(p.gather_security_groups())
    }),
    AwsObject::native("aws_ec2_network_acl", |p, _| {
        Box::pin(p.gather_network_acls())
    }),
    AwsObject::native("aws_ec2_subnet", |p, _| Box::pin(p.gather_subnets())),
    AwsObject::native("aws_vpc_peering_connection", |p, _| {
        Box::pin(p.gather_peering_connections())
    }),
    AwsObject::native("aws_vpc_endpoint", |p, _| {
        Box::pin(p.gather_vpc_endpoints())
    }),
];

/// Remote server administration ports, as CIS AWS Foundations 5.1–5.3 name them.
const ADMIN_PORTS: &[u16] = &[22, 3389];

/// Database and data-store ports (SQL Server, Oracle, MySQL, PostgreSQL,
/// Redis, Cassandra, Elasticsearch/OpenSearch, Memcached, MongoDB, Kafka).
const DATA_PORTS: &[u16] = &[
    1433, 1434, 1521, 2483, 2484, 3306, 5432, 6379, 7199, 9042, 9092, 9160, 9200, 9300, 11211,
    27017, 27018,
];

/// The default list of AWS Security Hub control EC2.19 ("Security groups
/// should not allow unrestricted access to ports with high risk").
const HIGH_RISK_PORTS: &[u16] = &[
    20, 21, 22, 23, 25, 110, 135, 143, 445, 1433, 1434, 3000, 3306, 3389, 4333, 5000, 5432, 5500,
    5601, 8080, 8088, 8888, 9200, 9300,
];

const ANY_V4: &str = "0.0.0.0/0";
const ANY_V6: &str = "::/0";

// ───────────────────────────── security groups ─────────────────────────────

/// One `ipPermissions` item.
#[derive(Debug)]
struct Grant {
    protocol: String,
    /// `None` when the protocol carries no port (all traffic).
    ports: Option<(i64, i64)>,
    v4: Vec<String>,
    v6: Vec<String>,
    /// Every source of the item: CIDRs, security groups, prefix lists.
    sources: usize,
}

fn grants(perms: Option<&Value>) -> Vec<Grant> {
    repeated(perms, "item")
        .into_iter()
        .map(|p| {
            let v4: Vec<String> = repeated(p.get("ipRanges"), "item")
                .into_iter()
                .map(|r| text(r, "cidrIp").to_string())
                .collect();
            let v6: Vec<String> = repeated(p.get("ipv6Ranges"), "item")
                .into_iter()
                .map(|r| text(r, "cidrIpv6").to_string())
                .collect();
            let others = repeated(p.get("groups"), "item").len()
                + repeated(p.get("prefixListIds"), "item").len();
            let port = |k: &str| {
                p.get(k)
                    .and_then(|v| v.as_str())
                    .and_then(|s| s.parse().ok())
            };
            let ports = match (port("fromPort"), port("toPort")) {
                (Some(from), Some(to)) if from >= 0 => Some((from, to)),
                _ => None,
            };
            Grant {
                protocol: text(p, "ipProtocol").to_ascii_lowercase(),
                ports,
                sources: v4.len() + v6.len() + others,
                v4,
                v6,
            }
        })
        .collect()
}

fn is_all_traffic(protocol: &str) -> bool {
    protocol == "-1" || protocol == "all"
}

fn protocol_is(protocol: &str, names: &[&str]) -> bool {
    names.contains(&protocol)
}

const TCP: &[&str] = &["tcp", "6"];
const TCP_UDP: &[&str] = &["tcp", "6", "udp", "17"];

/// Whether a grant lets `port` in over one of `protocols` (or all traffic).
fn grant_covers(g: &Grant, port: u16, protocols: &[&str]) -> bool {
    if is_all_traffic(&g.protocol) {
        return true;
    }
    if !protocol_is(&g.protocol, protocols) {
        return false;
    }
    match g.ports {
        Some((from, to)) => from <= port as i64 && port as i64 <= to,
        // tcp/udp always carry a range; without one, assume every port.
        None => true,
    }
}

fn from_internet(g: &Grant, v6: bool) -> bool {
    if v6 {
        g.v6.iter().any(|c| c == ANY_V6)
    } else {
        g.v4.iter().any(|c| c == ANY_V4)
    }
}

/// The `ports` reachable from `0.0.0.0/0` (or `::/0` when `v6`).
fn open_ports(grants: &[Grant], ports: &[u16], protocols: &[&str], v6: bool) -> Vec<u16> {
    ports
        .iter()
        .copied()
        .filter(|port| {
            grants
                .iter()
                .any(|g| from_internet(g, v6) && grant_covers(g, *port, protocols))
        })
        .collect()
}

fn open_ports_any_family(grants: &[Grant], ports: &[u16], protocols: &[&str]) -> Vec<u16> {
    let mut out = open_ports(grants, ports, protocols, false);
    out.extend(open_ports(grants, ports, protocols, true));
    out.sort_unstable();
    out.dedup();
    out
}

fn normalize_security_group(item: &Value, attached_enis: usize) -> Value {
    let ingress = grants(item.get("ipPermissions"));
    let egress = grants(item.get("ipPermissionsEgress"));
    let internet = |g: &&Grant| from_internet(g, false) || from_internet(g, true);

    let all_traffic_from_internet = ingress.iter().filter(internet).any(|g| {
        is_all_traffic(&g.protocol)
            || (protocol_is(&g.protocol, TCP_UDP) && g.ports == Some((0, 65535)))
    });
    // Security Hub EC2.18: only 80 and 443 may be open to the world.
    let non_web_ports_from_internet = ingress.iter().filter(internet).any(|g| {
        if is_all_traffic(&g.protocol) {
            return true;
        }
        if !protocol_is(&g.protocol, TCP_UDP) {
            return false; // ICMP carries no port
        }
        !matches!(g.ports, Some((80, 80)) | Some((443, 443)))
    });

    let name = text(item, "groupName");
    json!({
        "id": text(item, "groupId"),
        "name": name,
        "vpc_id": text(item, "vpcId"),
        "is_default": name == "default",
        // One per source, as CloudFormation's SecurityGroupIngress counts
        // them: what CIS 5.4 means by "no rule".
        "ingress_rules_count": ingress.iter().map(|g| g.sources).sum::<usize>(),
        "egress_rules_count": egress.iter().map(|g| g.sources).sum::<usize>(),
        "ipv4_open_admin_ports": open_ports(&ingress, ADMIN_PORTS, TCP_UDP, false),
        "ipv6_open_admin_ports": open_ports(&ingress, ADMIN_PORTS, TCP_UDP, true),
        "internet_open_data_ports": open_ports_any_family(&ingress, DATA_PORTS, TCP),
        "internet_open_high_risk_ports": open_ports_any_family(&ingress, HIGH_RISK_PORTS, TCP_UDP),
        "all_traffic_from_internet": all_traffic_from_internet,
        "non_web_ports_from_internet": non_web_ports_from_internet,
        "attached_eni_count": attached_enis,
    })
}

// ───────────────────────────── network ACLs ─────────────────────────────

/// Whether `port` is let in from `cidr` (`0.0.0.0/0` or `::/0`): NACL
/// entries are evaluated in ascending rule number and the first one matching
/// the whole Internet decides. Narrower entries cover only part of it and do
/// not change whether the Internet as a whole is allowed.
fn nacl_allows(entries: &[&Value], port: u16, v6: bool) -> bool {
    let mut ingress: Vec<(i64, &Value)> = entries
        .iter()
        .filter(|e| e.get("egress").and_then(as_bool) == Some(false))
        .filter_map(|e| Some((text(e, "ruleNumber").parse().ok()?, *e)))
        .collect();
    ingress.sort_by_key(|(n, _)| *n);
    for (_, e) in ingress {
        let cidr = if v6 {
            text(e, "ipv6CidrBlock")
        } else {
            text(e, "cidrBlock")
        };
        if cidr != if v6 { ANY_V6 } else { ANY_V4 } {
            continue;
        }
        let protocol = text(e, "protocol");
        let covers = is_all_traffic(protocol)
            || (protocol_is(protocol, TCP_UDP)
                && match (
                    e.pointer("/portRange/from").and_then(as_u64),
                    e.pointer("/portRange/to").and_then(as_u64),
                ) {
                    (Some(from), Some(to)) => from <= port as u64 && port as u64 <= to,
                    _ => true,
                });
        if covers {
            return text(e, "ruleAction") == "allow";
        }
    }
    false
}

fn normalize_network_acl(item: &Value) -> Value {
    let entries = repeated(item.get("entrySet"), "item");
    let open = |v6: bool| -> Vec<u16> {
        ADMIN_PORTS
            .iter()
            .copied()
            .filter(|p| nacl_allows(&entries, *p, v6))
            .collect()
    };
    json!({
        "id": text(item, "networkAclId"),
        "name": name_or(item, text(item, "networkAclId")),
        "vpc_id": text(item, "vpcId"),
        "is_default": item.get("default").and_then(as_bool).unwrap_or(false),
        "ipv4_open_admin_ports": open(false),
        "ipv6_open_admin_ports": open(true),
        "subnet_count": repeated(item.get("associationSet"), "item").len(),
    })
}

// ───────────────────────────── VPCs, subnets, peering, endpoints ─────────────

fn normalize_vpc(item: &Value, flow_logged: &HashSet<&str>, enis: &HashMap<&str, usize>) -> Value {
    let id = text(item, "vpcId");
    json!({
        "id": id,
        "name": name_or(item, id),
        "cidr_block": text(item, "cidrBlock"),
        "is_default": item.get("isDefault").and_then(as_bool).unwrap_or(false),
        "enable_flow_logs": flow_logged.contains(id),
        "network_interface_count": enis.get(id).copied().unwrap_or(0),
    })
}

fn normalize_subnet(item: &Value) -> Option<Value> {
    Some(json!({
        "id": text(item, "subnetId"),
        "name": name_or(item, text(item, "subnetId")),
        "vpc_id": text(item, "vpcId"),
        "availability_zone": text(item, "availabilityZone"),
        "default_for_az": item.get("defaultForAz").and_then(as_bool).unwrap_or(false),
        "map_public_ip_on_launch": as_bool(item.get("mapPublicIpOnLaunch")?)?,
    }))
}

fn vpc_cidrs(info: Option<&Value>) -> Vec<String> {
    let Some(info) = info else {
        return Vec::new();
    };
    let mut out: Vec<String> = repeated(info.get("cidrBlockSet"), "item")
        .into_iter()
        .map(|c| text(c, "cidrBlock").to_string())
        .collect();
    out.extend(
        repeated(info.get("ipv6CidrBlockSet"), "item")
            .into_iter()
            .map(|c| text(c, "ipv6CidrBlock").to_string()),
    );
    let main = text(info, "cidrBlock");
    if !main.is_empty() {
        out.push(main.to_string());
    }
    out.retain(|c| !c.is_empty());
    out.sort();
    out.dedup();
    out
}

/// CIS 5.5 asks that peering routes be "least access": a route through the
/// peering towards the whole peer VPC (or the whole Internet) is not.
fn normalize_peering(item: &Value, route_tables: &[Value]) -> Value {
    let id = text(item, "vpcPeeringConnectionId");
    let mut broad: Vec<String> = vpc_cidrs(item.get("requesterVpcInfo"));
    broad.extend(vpc_cidrs(item.get("accepterVpcInfo")));
    broad.push(ANY_V4.into());
    broad.push(ANY_V6.into());

    let mut wide_routes: Vec<String> = Vec::new();
    for table in route_tables {
        for route in repeated(table.get("routeSet"), "item") {
            if text(route, "vpcPeeringConnectionId") != id {
                continue;
            }
            for dest in [
                text(route, "destinationCidrBlock"),
                text(route, "destinationIpv6CidrBlock"),
            ] {
                if !dest.is_empty() && broad.iter().any(|b| b == dest) {
                    wide_routes.push(format!("{}:{dest}", text(table, "routeTableId")));
                }
            }
        }
    }
    let requester = text(
        item.get("requesterVpcInfo").unwrap_or(&Value::Null),
        "ownerId",
    );
    let accepter = text(
        item.get("accepterVpcInfo").unwrap_or(&Value::Null),
        "ownerId",
    );
    json!({
        "id": id,
        "name": name_or(item, id),
        "status": item.pointer("/status/code").and_then(|v| v.as_str()).unwrap_or_default(),
        "requester_vpc_id": item.pointer("/requesterVpcInfo/vpcId").and_then(|v| v.as_str()).unwrap_or_default(),
        "accepter_vpc_id": item.pointer("/accepterVpcInfo/vpcId").and_then(|v| v.as_str()).unwrap_or_default(),
        "cross_account": !requester.is_empty() && !accepter.is_empty() && requester != accepter,
        "routes_to_whole_peer": wide_routes,
    })
}

fn normalize_vpc_endpoint(item: &Value) -> Option<Value> {
    let raw = text(item, "policyDocument");
    // Gateway Load Balancer endpoints, and interface endpoints of services
    // that do not support endpoint policies, carry no policy at all: there is
    // no policy to be too broad.
    let allows_everyone = if raw.is_empty() {
        false
    } else {
        let doc = parse_policy(raw).or_else(|| parse_policy(&percent_decode(raw)))?;
        policy_allows_everyone(&doc)
    };
    Some(json!({
        "id": text(item, "vpcEndpointId"),
        "vpc_id": text(item, "vpcId"),
        "service_name": text(item, "serviceName"),
        "type": text(item, "vpcEndpointType"),
        "has_policy": !raw.is_empty(),
        "policy_allows_everyone": allows_everyone,
    }))
}

// ───────────────────────────── gatherers ─────────────────────────────

impl AwsProvider {
    async fn ec2_network_interfaces(&self) -> Result<Arc<Vec<Value>>, ProviderError> {
        self.memoized("ec2.network_interfaces", || async move {
            self.ec2_describe(
                "DescribeNetworkInterfaces",
                "networkInterfaceSet",
                &[("MaxResults", "1000".into())],
            )
            .await
        })
        .await
    }

    async fn gather_vpcs(&self) -> Result<Vec<Value>, ProviderError> {
        // If the flow-log listing fails, the VPC object fails too: answering
        // `false` for every VPC would invent a finding on the entire estate.
        let flow_logs = self
            .ec2_describe(
                "DescribeFlowLogs",
                "flowLogSet",
                &[("MaxResults", "1000".into())],
            )
            .await?;
        let flow_logged: HashSet<&str> = flow_logs.iter().map(|f| text(f, "resourceId")).collect();
        let enis = self.ec2_network_interfaces().await?;
        let mut per_vpc: HashMap<&str, usize> = HashMap::new();
        for eni in enis.iter() {
            *per_vpc.entry(text(eni, "vpcId")).or_default() += 1;
        }
        let vpcs = self.ec2_describe("DescribeVpcs", "vpcSet", &[]).await?;
        Ok(vpcs
            .iter()
            .map(|v| normalize_vpc(v, &flow_logged, &per_vpc))
            .collect())
    }

    async fn gather_security_groups(&self) -> Result<Vec<Value>, ProviderError> {
        let enis = self.ec2_network_interfaces().await?;
        let mut attached: HashMap<&str, usize> = HashMap::new();
        for eni in enis.iter() {
            for g in repeated(eni.get("groupSet"), "item") {
                *attached.entry(text(g, "groupId")).or_default() += 1;
            }
        }
        let groups = self
            .ec2_describe(
                "DescribeSecurityGroups",
                "securityGroupInfo",
                &[("MaxResults", "1000".into())],
            )
            .await?;
        Ok(groups
            .iter()
            .map(|g| {
                let n = attached.get(text(g, "groupId")).copied().unwrap_or(0);
                normalize_security_group(g, n)
            })
            .collect())
    }

    async fn gather_network_acls(&self) -> Result<Vec<Value>, ProviderError> {
        let acls = self
            .ec2_describe(
                "DescribeNetworkAcls",
                "networkAclSet",
                &[("MaxResults", "1000".into())],
            )
            .await?;
        Ok(acls.iter().map(normalize_network_acl).collect())
    }

    async fn gather_subnets(&self) -> Result<Vec<Value>, ProviderError> {
        let subnets = self
            .ec2_describe(
                "DescribeSubnets",
                "subnetSet",
                &[("MaxResults", "1000".into())],
            )
            .await?;
        Ok(subnets.iter().filter_map(normalize_subnet).collect())
    }

    async fn gather_peering_connections(&self) -> Result<Vec<Value>, ProviderError> {
        let peerings = self
            .ec2_describe(
                "DescribeVpcPeeringConnections",
                "vpcPeeringConnectionSet",
                &[("MaxResults", "1000".into())],
            )
            .await?;
        let active: Vec<&Value> = peerings
            .iter()
            .filter(|p| p.pointer("/status/code").and_then(|v| v.as_str()) == Some("active"))
            .collect();
        if active.is_empty() {
            return Ok(Vec::new());
        }
        let tables = self
            .ec2_describe(
                "DescribeRouteTables",
                "routeTableSet",
                &[("MaxResults", "100".into())],
            )
            .await?;
        Ok(active
            .into_iter()
            .map(|p| normalize_peering(p, &tables))
            .collect())
    }

    async fn gather_vpc_endpoints(&self) -> Result<Vec<Value>, ProviderError> {
        let endpoints = self
            .ec2_describe(
                "DescribeVpcEndpoints",
                "vpcEndpointSet",
                &[("MaxResults", "1000".into())],
            )
            .await?;
        Ok(endpoints
            .iter()
            .filter_map(|e| {
                let n = normalize_vpc_endpoint(e);
                if n.is_none() {
                    tracing::warn!(
                        endpoint = text(e, "vpcEndpointId"),
                        "AWS: VPC endpoint policy is not valid JSON; not scored"
                    );
                }
                n
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `DescribeSecurityGroups` example of
    /// <https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeSecurityGroups.html>,
    /// with the ingress widened to cover every case the rules distinguish.
    const DESCRIBE_SECURITY_GROUPS: &str = r#"<DescribeSecurityGroupsResponse xmlns="http://ec2.amazonaws.com/doc/2016-11-15/">
   <requestId>59dbff89-35bd-4eac-99ed-be587EXAMPLE</requestId>
   <securityGroupInfo>
      <item>
         <ownerId>123456789012</ownerId>
         <groupId>sg-1a2b3c4d</groupId>
         <groupName>WebServers</groupName>
         <groupDescription>Web Servers</groupDescription>
         <vpcId>vpc-614cc409</vpcId>
         <ipPermissions>
            <item>
               <ipProtocol>tcp</ipProtocol>
               <fromPort>80</fromPort>
               <toPort>80</toPort>
               <groups/>
               <ipRanges><item><cidrIp>0.0.0.0/0</cidrIp></item></ipRanges>
               <prefixListIds/>
            </item>
            <item>
               <ipProtocol>tcp</ipProtocol>
               <fromPort>3300</fromPort>
               <toPort>3400</toPort>
               <groups/>
               <ipRanges/>
               <ipv6Ranges><item><cidrIpv6>::/0</cidrIpv6></item></ipv6Ranges>
            </item>
            <item>
               <ipProtocol>tcp</ipProtocol>
               <fromPort>22</fromPort>
               <toPort>22</toPort>
               <groups><item><userId>123456789012</userId><groupId>sg-bastion</groupId></item></groups>
               <ipRanges><item><cidrIp>10.0.0.0/8</cidrIp></item></ipRanges>
            </item>
         </ipPermissions>
         <ipPermissionsEgress>
            <item>
               <ipProtocol>-1</ipProtocol>
               <groups/>
               <ipRanges><item><cidrIp>0.0.0.0/0</cidrIp></item></ipRanges>
            </item>
         </ipPermissionsEgress>
      </item>
      <item>
         <groupId>sg-open</groupId>
         <groupName>default</groupName>
         <vpcId>vpc-614cc409</vpcId>
         <ipPermissions>
            <item>
               <ipProtocol>-1</ipProtocol>
               <ipRanges><item><cidrIp>0.0.0.0/0</cidrIp></item></ipRanges>
            </item>
         </ipPermissions>
         <ipPermissionsEgress/>
      </item>
   </securityGroupInfo>
</DescribeSecurityGroupsResponse>"#;

    fn groups() -> Vec<Value> {
        let doc = parse_xml(DESCRIBE_SECURITY_GROUPS).unwrap();
        repeated(doc.get("securityGroupInfo"), "item")
            .into_iter()
            .map(|g| normalize_security_group(g, 0))
            .collect()
    }

    #[test]
    fn computes_what_a_security_group_exposes() {
        let sgs = groups();
        let web = &sgs[0];
        assert_eq!(web["ipv4_open_admin_ports"], json!([]));
        // 3300-3400 open to ::/0 covers RDP (3389) and MySQL (3306).
        assert_eq!(web["ipv6_open_admin_ports"], json!([3389]));
        assert_eq!(web["internet_open_data_ports"], json!([3306]));
        assert_eq!(web["internet_open_high_risk_ports"], json!([3306, 3389]));
        assert_eq!(web["all_traffic_from_internet"], json!(false));
        assert_eq!(web["non_web_ports_from_internet"], json!(true));
        assert_eq!(web["ingress_rules_count"], json!(4));
        assert_eq!(web["egress_rules_count"], json!(1));
        assert_eq!(web["is_default"], json!(false));

        // All traffic carries no port, and is the worst case of all.
        let open = &sgs[1];
        assert_eq!(open["ipv4_open_admin_ports"], json!([22, 3389]));
        assert_eq!(open["ipv6_open_admin_ports"], json!([]));
        assert_eq!(open["all_traffic_from_internet"], json!(true));
        assert_eq!(open["is_default"], json!(true));
        assert_eq!(open["egress_rules_count"], json!(0));
    }

    #[test]
    fn a_web_only_group_is_not_flagged() {
        let doc = parse_xml(
            "<R><s><item><groupId>sg-w</groupId><groupName>web</groupName><ipPermissions>\
             <item><ipProtocol>tcp</ipProtocol><fromPort>443</fromPort><toPort>443</toPort>\
             <ipRanges><item><cidrIp>0.0.0.0/0</cidrIp></item></ipRanges></item>\
             <item><ipProtocol>icmp</ipProtocol><fromPort>-1</fromPort><toPort>-1</toPort>\
             <ipRanges><item><cidrIp>0.0.0.0/0</cidrIp></item></ipRanges></item>\
             </ipPermissions></item></s></R>",
        )
        .unwrap();
        let g = normalize_security_group(repeated(doc.get("s"), "item")[0], 3);
        assert_eq!(g["non_web_ports_from_internet"], json!(false));
        assert_eq!(g["all_traffic_from_internet"], json!(false));
        assert_eq!(g["internet_open_high_risk_ports"], json!([]));
        assert_eq!(g["attached_eni_count"], json!(3));
    }

    /// `DescribeNetworkAcls` example of
    /// <https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeNetworkAcls.html>.
    #[test]
    fn evaluates_nacl_entries_in_rule_order() {
        let doc = parse_xml(
            r#"<DescribeNetworkAclsResponse xmlns="http://ec2.amazonaws.com/doc/2016-11-15/">
   <requestId>59dbff89-35bd-4eac-99ed-be587EXAMPLE</requestId>
   <networkAclSet>
   <item>
     <networkAclId>acl-5566953c</networkAclId>
     <vpcId>vpc-5266953b</vpcId>
     <default>true</default>
     <entrySet>
       <item><ruleNumber>100</ruleNumber><protocol>-1</protocol><ruleAction>allow</ruleAction>
             <egress>true</egress><cidrBlock>0.0.0.0/0</cidrBlock></item>
       <item><ruleNumber>32767</ruleNumber><protocol>-1</protocol><ruleAction>deny</ruleAction>
             <egress>true</egress><cidrBlock>0.0.0.0/0</cidrBlock></item>
       <item><ruleNumber>100</ruleNumber><protocol>-1</protocol><ruleAction>allow</ruleAction>
             <egress>false</egress><cidrBlock>0.0.0.0/0</cidrBlock></item>
       <item><ruleNumber>32767</ruleNumber><protocol>-1</protocol><ruleAction>deny</ruleAction>
             <egress>false</egress><cidrBlock>0.0.0.0/0</cidrBlock></item>
     </entrySet>
     <associationSet/>
     <tagSet/>
   </item>
   <item>
     <networkAclId>acl-guarded</networkAclId>
     <vpcId>vpc-5266953b</vpcId>
     <default>false</default>
     <entrySet>
       <item><ruleNumber>90</ruleNumber><protocol>6</protocol><ruleAction>deny</ruleAction>
             <egress>false</egress><cidrBlock>0.0.0.0/0</cidrBlock><portRange><from>22</from><to>22</to></portRange></item>
       <item><ruleNumber>100</ruleNumber><protocol>6</protocol><ruleAction>allow</ruleAction>
             <egress>false</egress><cidrBlock>0.0.0.0/0</cidrBlock><portRange><from>0</from><to>65535</to></portRange></item>
       <item><ruleNumber>110</ruleNumber><protocol>-1</protocol><ruleAction>allow</ruleAction>
             <egress>false</egress><ipv6CidrBlock>::/0</ipv6CidrBlock></item>
     </entrySet>
     <associationSet><item><networkAclAssociationId>aclassoc-1</networkAclAssociationId><subnetId>subnet-1</subnetId></item></associationSet>
   </item>
   </networkAclSet>
</DescribeNetworkAclsResponse>"#,
        )
        .unwrap();
        let acls: Vec<Value> = repeated(doc.get("networkAclSet"), "item")
            .into_iter()
            .map(normalize_network_acl)
            .collect();
        // The default NACL allows everything in.
        assert_eq!(acls[0]["ipv4_open_admin_ports"], json!([22, 3389]));
        assert_eq!(acls[0]["subnet_count"], json!(0));
        // Rule 90 denies SSH before rule 100 allows every TCP port.
        assert_eq!(acls[1]["ipv4_open_admin_ports"], json!([3389]));
        assert_eq!(acls[1]["ipv6_open_admin_ports"], json!([22, 3389]));
        assert_eq!(acls[1]["subnet_count"], json!(1));
    }

    #[test]
    fn flags_peering_routes_to_the_whole_peer_vpc() {
        let peering = json!({
            "vpcPeeringConnectionId": "pcx-1",
            "status": { "code": "active" },
            "requesterVpcInfo": { "ownerId": "111111111111", "vpcId": "vpc-a", "cidrBlock": "10.0.0.0/16",
                                  "cidrBlockSet": { "item": { "cidrBlock": "10.0.0.0/16" } } },
            "accepterVpcInfo": { "ownerId": "222222222222", "vpcId": "vpc-b", "cidrBlock": "10.1.0.0/16" }
        });
        let tables = vec![
            json!({ "routeTableId": "rtb-wide", "routeSet": { "item": [
                { "destinationCidrBlock": "10.0.0.0/16", "gatewayId": "local" },
                { "destinationCidrBlock": "10.1.0.0/16", "vpcPeeringConnectionId": "pcx-1" }
            ]}}),
            json!({ "routeTableId": "rtb-narrow", "routeSet": { "item":
                { "destinationCidrBlock": "10.1.4.0/24", "vpcPeeringConnectionId": "pcx-1" } }}),
        ];
        let p = normalize_peering(&peering, &tables);
        assert_eq!(p["routes_to_whole_peer"], json!(["rtb-wide:10.1.0.0/16"]));
        assert_eq!(p["cross_account"], json!(true));
        let narrow = normalize_peering(&peering, &tables[1..]);
        assert_eq!(narrow["routes_to_whole_peer"], json!([]));
    }

    #[test]
    fn normalizes_vpcs_subnets_and_endpoints() {
        let flow: HashSet<&str> = ["vpc-a"].into();
        let enis: HashMap<&str, usize> = [("vpc-b", 2)].into();
        let a = normalize_vpc(
            &json!({ "vpcId": "vpc-a", "cidrBlock": "10.0.0.0/16", "isDefault": "false" }),
            &flow,
            &enis,
        );
        assert_eq!(a["enable_flow_logs"], json!(true));
        let b = normalize_vpc(
            &json!({ "vpcId": "vpc-b", "isDefault": "true" }),
            &flow,
            &enis,
        );
        assert_eq!(b["enable_flow_logs"], json!(false));
        assert_eq!(b["is_default"], json!(true));
        assert_eq!(b["network_interface_count"], json!(2));

        let s = normalize_subnet(&json!({ "subnetId": "subnet-1", "mapPublicIpOnLaunch": "true" }))
            .unwrap();
        assert_eq!(s["map_public_ip_on_launch"], json!(true));
        assert!(normalize_subnet(&json!({ "subnetId": "subnet-2" })).is_none());

        // The default policy of a gateway endpoint: full access for anyone.
        let full = normalize_vpc_endpoint(&json!({
            "vpcEndpointId": "vpce-1", "vpcEndpointType": "Gateway",
            "serviceName": "com.amazonaws.us-east-1.s3",
            "policyDocument": r#"{"Version":"2008-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"*","Resource":"*"}]}"#
        }))
        .unwrap();
        assert_eq!(full["policy_allows_everyone"], json!(true));
        let scoped = normalize_vpc_endpoint(&json!({
            "vpcEndpointId": "vpce-2",
            "policyDocument": r#"{"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"*","Condition":{"StringEquals":{"aws:PrincipalOrgID":"o-abc"}}}]}"#
        }))
        .unwrap();
        assert_eq!(scoped["policy_allows_everyone"], json!(false));
        let gwlb = normalize_vpc_endpoint(&json!({ "vpcEndpointId": "vpce-3",
            "vpcEndpointType": "GatewayLoadBalancer" }))
        .unwrap();
        assert_eq!(gwlb["has_policy"], json!(false));
        assert_eq!(gwlb["policy_allows_everyone"], json!(false));
    }
}
