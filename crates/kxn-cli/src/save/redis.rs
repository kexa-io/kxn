use anyhow::{Context, Result};
use kxn_rules::SaveConfig;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

use super::{MetricRecord, ScanRecord};

/// Longest a stream may grow before Redis trims its oldest entries
/// (`XADD ... MAXLEN ~`). Without a cap a daemon writing every cycle fills the
/// server's memory.
const STREAM_MAXLEN: u64 = 100_000;

/// Save scan results + metrics to Redis.
///
/// URL format: `redis://[user:password@]host[:6379]/channel`
///
/// Each event is appended to the stream `channel` (`XADD`, field `data`, so the
/// events stay readable after the fact) and published on the pub/sub channel
/// of the same name (`PUBLISH`, for live subscribers). Speaks the Redis
/// protocol directly — no proxy.
///
/// `redis+webdis://host:7379/channel` keeps the former behaviour: `PUBLISH`
/// only, through a Webdis HTTP proxy.
pub async fn save(
    config: &SaveConfig,
    records: &[ScanRecord],
    metrics: &[MetricRecord],
) -> Result<()> {
    let events = build_events(config, records, metrics)?;
    if events.is_empty() {
        return Ok(());
    }
    if config.url.starts_with("redis+webdis://") {
        return publish_webdis(&config.url, &events).await;
    }

    let target = RedisTarget::parse(&config.url)?;
    let mut conn = RedisConn::connect(&target).await?;
    let maxlen = STREAM_MAXLEN.to_string();
    for event in &events {
        conn.command(&[
            "XADD", &target.channel, "MAXLEN", "~", &maxlen, "*", "data", event,
        ])
        .await
        .context("Redis XADD failed")?;
        conn.command(&["PUBLISH", &target.channel, event])
            .await
            .context("Redis PUBLISH failed")?;
    }
    Ok(())
}

fn build_events(
    config: &SaveConfig,
    records: &[ScanRecord],
    metrics: &[MetricRecord],
) -> Result<Vec<String>> {
    let mut events = Vec::new();
    for r in records {
        if config.only_errors && !r.error {
            continue;
        }
        events.push(serde_json::to_string(&serde_json::json!({
            "type": "scan",
            "target": r.target,
            "provider": r.provider,
            "rule_name": r.rule_name,
            "level": r.level,
            "level_label": r.level_label,
            "error": r.error,
            "messages": r.messages,
            "batch_id": r.batch_id,
            "origin": config.origin,
            "timestamp": r.timestamp.to_rfc3339(),
        }))?);
    }
    for m in metrics {
        events.push(serde_json::to_string(&serde_json::json!({
            "type": "metric",
            "target": m.target,
            "provider": m.provider,
            "resource_type": m.resource_type,
            "metric_name": m.metric_name,
            "value_num": m.value_num,
            "value_str": m.value_str,
            "object": m.object,
            "origin": config.origin,
            "timestamp": m.timestamp.to_rfc3339(),
        }))?);
    }
    Ok(events)
}

#[derive(Debug, PartialEq)]
struct RedisTarget {
    host: String,
    port: u16,
    username: Option<String>,
    password: Option<String>,
    channel: String,
}

impl RedisTarget {
    fn parse(url: &str) -> Result<Self> {
        if url.starts_with("rediss://") {
            anyhow::bail!("rediss:// (Redis over TLS) is not supported yet; use redis://");
        }
        let parsed = url::Url::parse(url).context("invalid Redis URI")?;
        let host = parsed
            .host_str()
            .filter(|h| !h.is_empty())
            .context("Redis URI must be: redis://[user:password@]host:6379/channel")?
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();
        let channel = parsed.path().trim_start_matches('/');
        let channel = if channel.is_empty() { "kxn" } else { channel };
        let channel = urlencoding::decode(channel)
            .context("invalid channel in Redis URI")?
            .into_owned();
        let decode = |s: &str| -> Result<String> {
            Ok(urlencoding::decode(s).context("invalid credentials in Redis URI")?.into_owned())
        };
        let password = parsed.password().map(decode).transpose()?;
        let username = Some(parsed.username())
            .filter(|u| !u.is_empty())
            .map(decode)
            .transpose()?;
        Ok(Self {
            host,
            port: parsed.port().unwrap_or(6379),
            username,
            password,
            channel,
        })
    }
}

/// A minimal RESP2 client: enough to authenticate and send commands one by
/// one, reading each reply so an error reply fails the save.
struct RedisConn {
    stream: BufReader<TcpStream>,
}

impl RedisConn {
    async fn connect(target: &RedisTarget) -> Result<Self> {
        let tcp = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            TcpStream::connect((target.host.as_str(), target.port)),
        )
        .await
        .context("Redis connection timed out")?
        .with_context(|| format!("cannot connect to Redis at {}:{}", target.host, target.port))?;
        let mut conn = Self { stream: BufReader::new(tcp) };
        if let Some(password) = &target.password {
            let reply = match &target.username {
                Some(user) => conn.command(&["AUTH", user, password]).await,
                None => conn.command(&["AUTH", password]).await,
            };
            // The reply text is the server's, never the password.
            reply.context("Redis AUTH failed")?;
        }
        Ok(conn)
    }

    async fn command(&mut self, args: &[&str]) -> Result<Reply> {
        self.stream.get_mut().write_all(&encode_command(args)).await?;
        tokio::time::timeout(std::time::Duration::from_secs(30), read_reply(&mut self.stream))
            .await
            .context("Redis reply timed out")?
    }
}

fn encode_command(args: &[&str]) -> Vec<u8> {
    let mut out = format!("*{}\r\n", args.len()).into_bytes();
    for arg in args {
        out.extend_from_slice(format!("${}\r\n", arg.len()).as_bytes());
        out.extend_from_slice(arg.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out
}

#[derive(Debug, PartialEq)]
enum Reply {
    Status(String),
    Integer(i64),
    Bulk(Option<Vec<u8>>),
    Array(Vec<Reply>),
}

fn read_reply<'a, R: tokio::io::AsyncBufRead + Unpin + Send>(
    r: &'a mut R,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Reply>> + Send + 'a>> {
    Box::pin(async move {
        let mut line = String::new();
        if r.read_line(&mut line).await? == 0 {
            anyhow::bail!("Redis closed the connection");
        }
        let line = line.trim_end_matches(['\r', '\n']);
        let (kind, rest) = line.split_at(line.len().min(1));
        match kind {
            "+" => Ok(Reply::Status(rest.to_string())),
            "-" => anyhow::bail!("Redis error: {}", kxn_core::truncate(rest, 300)),
            ":" => Ok(Reply::Integer(rest.parse().context("bad Redis integer reply")?)),
            "$" => {
                let len: i64 = rest.parse().context("bad Redis bulk length")?;
                if len < 0 {
                    return Ok(Reply::Bulk(None));
                }
                let mut buf = vec![0u8; len as usize + 2];
                r.read_exact(&mut buf).await?;
                buf.truncate(len as usize);
                Ok(Reply::Bulk(Some(buf)))
            }
            "*" => {
                let n: i64 = rest.parse().context("bad Redis array length")?;
                let mut items = Vec::new();
                for _ in 0..n.max(0) {
                    items.push(read_reply(r).await?);
                }
                Ok(Reply::Array(items))
            }
            _ => anyhow::bail!("unexpected Redis reply: {}", kxn_core::truncate(line, 100)),
        }
    })
}

async fn publish_webdis(url: &str, events: &[String]) -> Result<()> {
    // redis+webdis://host:7379/channel → http://host:7379/PUBLISH/channel/<msg>
    let rest = url.strip_prefix("redis+webdis://").context("invalid Webdis URI")?;
    let (host_port, channel) = rest
        .split_once('/')
        .context("Webdis URI must be: redis+webdis://host:7379/channel")?;
    let host_port = if host_port.contains(':') {
        host_port.to_string()
    } else {
        format!("{host_port}:7379")
    };
    let client = crate::alerts::shared_client();
    for event in events {
        let url = format!(
            "http://{}/PUBLISH/{}/{}",
            host_port,
            urlencoding::encode(channel),
            urlencoding::encode(event),
        );
        client
            .get(&url)
            .send()
            .await
            .context("Webdis publish failed")?
            .error_for_status()
            .context("Webdis publish failed")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_host_port_password_and_channel() {
        let t = RedisTarget::parse("redis://:s3cr%40t@redis.kxn.svc:6380/kxn-events").unwrap();
        assert_eq!(
            t,
            RedisTarget {
                host: "redis.kxn.svc".into(),
                port: 6380,
                username: None,
                password: Some("s3cr@t".into()),
                channel: "kxn-events".into(),
            }
        );
    }

    #[test]
    fn defaults_port_and_channel() {
        let t = RedisTarget::parse("redis://default:pw@cache").unwrap();
        assert_eq!(t.port, 6379);
        assert_eq!(t.channel, "kxn");
        assert_eq!(t.username.as_deref(), Some("default"));
    }

    #[test]
    fn tls_is_refused_rather_than_sent_in_clear() {
        assert!(RedisTarget::parse("rediss://cache:6380/x").is_err());
    }

    #[test]
    fn encodes_resp_arrays() {
        assert_eq!(
            encode_command(&["PUBLISH", "ch", "{\"a\":1}"]),
            b"*3\r\n$7\r\nPUBLISH\r\n$2\r\nch\r\n$7\r\n{\"a\":1}\r\n".to_vec()
        );
    }

    #[tokio::test]
    async fn reads_every_reply_kind() {
        let mut input: &[u8] = b"+OK\r\n:3\r\n$5\r\nhello\r\n$-1\r\n*2\r\n:1\r\n+x\r\n";
        assert_eq!(read_reply(&mut input).await.unwrap(), Reply::Status("OK".into()));
        assert_eq!(read_reply(&mut input).await.unwrap(), Reply::Integer(3));
        assert_eq!(read_reply(&mut input).await.unwrap(), Reply::Bulk(Some(b"hello".to_vec())));
        assert_eq!(read_reply(&mut input).await.unwrap(), Reply::Bulk(None));
        assert_eq!(
            read_reply(&mut input).await.unwrap(),
            Reply::Array(vec![Reply::Integer(1), Reply::Status("x".into())])
        );
    }

    #[tokio::test]
    async fn an_error_reply_fails_the_command() {
        let mut input: &[u8] = b"-WRONGPASS invalid username-password pair\r\n";
        let err = read_reply(&mut input).await.unwrap_err().to_string();
        assert!(err.contains("WRONGPASS"), "{err}");
    }

    /// Live check against a real server: `KXN_TEST_REDIS_URL=redis://:pw@host:6379/kxn-it`.
    #[tokio::test]
    #[ignore = "needs a Redis server in KXN_TEST_REDIS_URL"]
    async fn live_xadd_and_publish() {
        let Ok(url) = std::env::var("KXN_TEST_REDIS_URL") else { return };
        let config = crate::save::parse_save_uri(&url).unwrap();
        let metric = MetricRecord {
            target: "it".into(),
            provider: "test".into(),
            resource_type: "kxn_scan".into(),
            metric_name: "rules_total".into(),
            value_num: Some(1.0),
            value_str: None,
            timestamp: chrono::Utc::now(),
            object: None,
        };
        save(&config, &[], &[metric]).await.unwrap();
        let target = RedisTarget::parse(&url).unwrap();
        let mut conn = RedisConn::connect(&target).await.unwrap();
        match conn.command(&["XLEN", &target.channel]).await.unwrap() {
            Reply::Integer(n) => assert!(n >= 1),
            other => panic!("unexpected XLEN reply {other:?}"),
        }
    }
}
