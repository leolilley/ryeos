use std::env;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::time::Duration;

use anyhow::{Context, anyhow};

use crate::envelope::Refusal;
use reqwest::blocking::Client;
use reqwest::redirect::Policy;
use scraper::Html;
use serde::{Deserialize, Serialize};
use url::{Host, Url};

const DEFAULT_TIMEOUT_SECS: u64 = 30;
const MAX_TIMEOUT_SECS: u64 = 50;
const DEFAULT_MAX_BYTES: usize = 1_000_000;
const MAX_MAX_BYTES: usize = 5_000_000;
const DEFAULT_MAX_OUTPUT_CHARS: usize = 50_000;
const MAX_MAX_OUTPUT_CHARS: usize = 200_000;
const MAX_REDIRECTS: usize = 10;
const USER_AGENT: &str = "Mozilla/5.0 (compatible; RyeOS/1.0; +https://ryeos.dev)";

#[derive(Debug, Deserialize)]
struct FetchParams {
    url: String,
    #[serde(default)]
    format: Option<FetchFormat>,
    #[serde(default)]
    timeout_secs: Option<u64>,
    #[serde(default)]
    max_bytes: Option<usize>,
    #[serde(default)]
    max_output_chars: Option<usize>,
    #[serde(default)]
    block_private_networks: Option<bool>,
    /// The fetch config the node verified and attached before launch. The
    /// tool reads no file for it; absent means blocking stays on.
    #[serde(default)]
    resolved_config: Option<FetchConfig>,
}

#[derive(Debug, Deserialize, Default)]
struct FetchConfig {
    #[serde(default)]
    allow_private_networks: bool,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
enum FetchFormat {
    #[default]
    Markdown,
    Text,
    Html,
}

#[derive(Debug, Serialize)]
pub struct FetchEnvelope {
    success: bool,
    url: String,
    final_url: String,
    status: u16,
    format: FetchFormat,
    content_type: String,
    bytes: usize,
    truncated: bool,
    output: String,
}

struct FetchResponse {
    final_url: Url,
    status: u16,
    content_type: String,
    charset: Option<String>,
    body: Vec<u8>,
    body_truncated: bool,
}

pub fn execute_json(raw: &str) -> anyhow::Result<FetchEnvelope> {
    let params: FetchParams = serde_json::from_str(raw).context("parse fetch params JSON")?;
    execute(params)
}

/// A call may lift private-network blocking only when the verified config
/// allows it; otherwise blocking stays on whatever the call asks.
fn blocks_private_networks(config: &FetchConfig, requested: Option<bool>) -> bool {
    if config.allow_private_networks {
        requested.unwrap_or(true)
    } else {
        true
    }
}

fn execute(mut params: FetchParams) -> anyhow::Result<FetchEnvelope> {
    let initial_url = parse_http_url(&params.url)?;
    let config = params.resolved_config.take().unwrap_or_default();
    let timeout_secs = params
        .timeout_secs
        .unwrap_or(DEFAULT_TIMEOUT_SECS)
        .clamp(1, MAX_TIMEOUT_SECS);
    let max_bytes = params
        .max_bytes
        .unwrap_or(DEFAULT_MAX_BYTES)
        .clamp(1, MAX_MAX_BYTES);
    let max_output_chars = params
        .max_output_chars
        .unwrap_or(DEFAULT_MAX_OUTPUT_CHARS)
        .clamp(1_000, MAX_MAX_OUTPUT_CHARS);
    let format = params.format.unwrap_or_default();
    let block_private_networks = blocks_private_networks(&config, params.block_private_networks);
    let response = fetch_url(
        initial_url.clone(),
        Duration::from_secs(timeout_secs),
        max_bytes,
        block_private_networks,
        &Network::system(),
    )?;
    let content = decode_body(&response.body, response.charset.as_deref());
    let is_html =
        response.content_type.contains("html") || content.to_ascii_lowercase().contains("<html");
    let converted = match (format, is_html) {
        (FetchFormat::Html, _) => content,
        (FetchFormat::Markdown, true) => html_to_markdown(&content),
        (FetchFormat::Text, true) => html_to_text(&content),
        (_, false) => content,
    };
    let (output, output_truncated) = truncate_chars(&converted, max_output_chars);
    Ok(FetchEnvelope {
        success: true,
        url: initial_url.to_string(),
        final_url: response.final_url.to_string(),
        status: response.status,
        format,
        content_type: response.content_type,
        bytes: response.body.len(),
        truncated: response.body_truncated || output_truncated,
        output,
    })
}

fn parse_http_url(raw: &str) -> anyhow::Result<Url> {
    let url = Url::parse(raw.trim()).context("parse url")?;
    match url.scheme() {
        "http" | "https" => Ok(url),
        scheme => Err(anyhow!(
            "URL scheme `{scheme}` is not allowed; use http:// or https://"
        )),
    }
}

/// What a fetch reads from its surroundings: the proxy environment, the name
/// lookup and the address classifier. Production reads the process
/// environment, the system resolver and `is_private_ip`; a test passes its own
/// so a redirect or a changing answer can be shown without touching the
/// network.
struct Network<'a> {
    env: &'a dyn Fn(&str) -> Option<String>,
    resolve: &'a dyn Fn(&str, u16) -> std::io::Result<Vec<SocketAddr>>,
    blocked: &'a dyn Fn(IpAddr) -> bool,
}

impl Network<'static> {
    fn system() -> Self {
        Network {
            env: &system_env,
            resolve: &system_resolve,
            blocked: &is_private_ip,
        }
    }
}

fn system_env(name: &str) -> Option<String> {
    env::var(name).ok()
}

fn system_resolve(host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
    Ok((host, port).to_socket_addrs()?.collect())
}

fn fetch_url(
    initial_url: Url,
    timeout: Duration,
    max_bytes: usize,
    block_private_networks: bool,
    net: &Network,
) -> anyhow::Result<FetchResponse> {
    let mut current = initial_url;
    for redirect_count in 0..=MAX_REDIRECTS {
        let client = build_client(&current, timeout, block_private_networks, net)?;
        let mut response = client
            .get(current.clone())
            .send()
            .with_context(|| format!("fetch {current}"))?;
        let status = response.status();
        if status.is_redirection() {
            if redirect_count == MAX_REDIRECTS {
                anyhow::bail!("too many redirects");
            }
            let location = response
                .headers()
                .get(reqwest::header::LOCATION)
                .ok_or_else(|| anyhow!("redirect without Location header"))?
                .to_str()
                .context("redirect Location is not valid UTF-8")?;
            current = current
                .join(location)
                .context("resolve redirect Location")?;
            parse_http_url(current.as_str())?;
            continue;
        }
        let raw_content_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let content_type = raw_content_type
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_string();
        let charset = extract_charset(&raw_content_type);
        let mut body = Vec::new();
        let mut limited = response.by_ref().take((max_bytes + 1) as u64);
        limited
            .read_to_end(&mut body)
            .context("read response body")?;
        let body_truncated = body.len() > max_bytes;
        body.truncate(max_bytes);
        return Ok(FetchResponse {
            final_url: current,
            status: status.as_u16(),
            content_type,
            charset,
            body,
            body_truncated,
        });
    }
    unreachable!()
}

fn build_client(
    url: &Url,
    timeout: Duration,
    block_private_networks: bool,
    net: &Network,
) -> anyhow::Result<Client> {
    let mut builder = ryeos_http_egress::blocking_client_builder()
        .timeout(timeout)
        .redirect(Policy::none())
        .user_agent(USER_AGENT);
    if block_private_networks {
        // A proxy resolves the name itself, so the address check below would
        // not bind the connection: refuse before any lookup or byte is sent.
        // A host the environment exempts goes direct, and the client is built
        // with no proxy so it is never silently proxied.
        check_not_proxied(url, net.env)?;
        builder = builder.no_proxy();
        let (host, addrs) = checked_resolution(url, net)?;
        if let Some(host) = host {
            builder = builder.resolve_to_addrs(&host, &addrs);
        }
    }
    builder.build().context("build HTTP client")
}

/// Refuse a target an environment proxy would carry, with the code
/// `fetch_proxy_unchecked`. A host that must be fetched through a proxy needs
/// private blocking turned off, which is an operator decision.
fn check_not_proxied(url: &Url, env: &dyn Fn(&str) -> Option<String>) -> anyhow::Result<()> {
    match ryeos_http_egress::proxy_for(url, env) {
        Some(proxy) => Err(Refusal::new(
            "fetch_proxy_unchecked",
            format!("fetch_proxy_unchecked: a proxy ({proxy}) would carry the request to {}, so the address check cannot bind the connection; the fetch was refused and nothing was sent. To fetch through a proxy, the node's owner sets `allow_private_networks: true` in a node-space `config/web/fetch.yaml` signed by a key the node trusts, and the tool call passes `block_private_networks: false`",
            url.host_str().unwrap_or("the target")
            ),
        )
        .into()),
        None => Ok(()),
    }
}

fn checked_resolution(
    url: &Url,
    net: &Network,
) -> anyhow::Result<(Option<String>, Vec<SocketAddr>)> {
    let host = url.host().ok_or_else(|| anyhow!("url has no host"))?;
    let port = url
        .port_or_known_default()
        .ok_or_else(|| anyhow!("url has no port"))?;
    let (resolver_host, addrs) = match host {
        Host::Domain(host) => {
            let addrs = (net.resolve)(host, port).with_context(|| format!("resolve {host}"))?;
            (Some(host.to_string()), addrs)
        }
        Host::Ipv4(ip) => (None, vec![SocketAddr::new(IpAddr::V4(ip), port)]),
        Host::Ipv6(ip) => (None, vec![SocketAddr::new(IpAddr::V6(ip), port)]),
    };
    if addrs.is_empty() {
        anyhow::bail!("resolve {host}: no addresses");
    }
    for addr in &addrs {
        if (net.blocked)(addr.ip()) {
            return Err(Refusal::new(
                "fetch_private_address",
                format!("target resolves to private or local address: {}", addr.ip()),
            )
            .into());
        }
    }
    Ok((resolver_host, addrs))
}

fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => is_private_v4(ip),
        IpAddr::V6(ip) => is_private_v6(ip),
    }
}

/// An IPv4 address a fetch must not reach: private, loopback, link-local
/// (which holds the 169.254.169.254 metadata address), shared address space
/// (100.64.0.0/10, where some clouds put their metadata service), the
/// benchmarking range, reserved and multicast space, and the unspecified
/// network.
fn is_private_v4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_multicast()
        || octets[0] == 0
        || (octets[0] == 100 && octets[1] & 0xc0 == 64)
        || (octets[0] == 198 && octets[1] & 0xfe == 18)
        || octets[0] >= 240
}

/// An IPv6 address a fetch must not reach: loopback, unspecified, unique-local,
/// link-local, site-local, multicast, and every form that embeds an IPv4
/// address (mapped, compatible, NAT64 64:ff9b::/96, 6to4 2002::/16), judged by
/// the IPv4 address it embeds.
fn is_private_v6(ip: Ipv6Addr) -> bool {
    let segments = ip.segments();
    if ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || segments[0] & 0xfe00 == 0xfc00
        || segments[0] & 0xffc0 == 0xfe80
        || segments[0] & 0xffc0 == 0xfec0
    {
        return true;
    }
    let embedded = if let Some(v4) = ip.to_ipv4_mapped() {
        Some(v4)
    } else if segments[..6] == [0, 0, 0, 0, 0, 0] || segments[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
        // IPv4-compatible (::a.b.c.d) and NAT64 (64:ff9b::/96) carry the
        // address in the last two segments.
        Some(embedded_v4(segments[6], segments[7]))
    } else if segments[0] == 0x2002 {
        Some(embedded_v4(segments[1], segments[2]))
    } else {
        None
    };
    embedded.is_some_and(is_private_v4)
}

fn embedded_v4(high: u16, low: u16) -> Ipv4Addr {
    let [a, b] = high.to_be_bytes();
    let [c, d] = low.to_be_bytes();
    Ipv4Addr::new(a, b, c, d)
}

/// Extract a `charset` label from a raw `Content-Type` header value, if present.
fn extract_charset(content_type: &str) -> Option<String> {
    content_type.split(';').skip(1).find_map(|part| {
        let (key, value) = part.split_once('=')?;
        if key.trim().eq_ignore_ascii_case("charset") {
            Some(value.trim().trim_matches('"').to_string())
        } else {
            None
        }
    })
}

/// Decode a response body using the declared charset, falling back to UTF-8.
fn decode_body(bytes: &[u8], charset: Option<&str>) -> String {
    if let Some(encoding) =
        charset.and_then(|label| encoding_rs::Encoding::for_label(label.as_bytes()))
    {
        let (decoded, _, _) = encoding.decode(bytes);
        return decoded.into_owned();
    }
    String::from_utf8_lossy(bytes).into_owned()
}

fn html_to_text(html: &str) -> String {
    let doc = Html::parse_document(html);
    doc.root_element()
        .text()
        .collect::<Vec<_>>()
        .join(" ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

const BLOCK_TAGS: &[&str] = &["h1", "h2", "h3", "h4", "h5", "h6", "p", "li", "pre"];

fn html_to_markdown(html: &str) -> String {
    let doc = Html::parse_document(html);
    let mut blocks = Vec::new();
    let Ok(sel) = scraper::Selector::parse("h1, h2, h3, h4, h5, h6, p, li, pre") else {
        return html_to_text(html);
    };
    for node in doc.select(&sel) {
        // Skip elements nested inside another block element (e.g. a <p>
        // inside an <li>); the enclosing block renders their text, so
        // emitting them separately would duplicate content.
        if has_block_ancestor(&node) {
            continue;
        }
        let name = node.value().name();
        let content = if name == "pre" {
            node.text().collect::<Vec<_>>().join("")
        } else {
            render_inline(&node)
        };
        if content.trim().is_empty() {
            continue;
        }
        blocks.push(match name {
            "h1" => format!("# {content}"),
            "h2" => format!("## {content}"),
            "h3" => format!("### {content}"),
            "h4" => format!("#### {content}"),
            "h5" => format!("##### {content}"),
            "h6" => format!("###### {content}"),
            "li" => format!("- {content}"),
            "pre" => format!("```\n{content}\n```"),
            _ => content,
        });
    }
    if blocks.is_empty() {
        html_to_text(html)
    } else {
        blocks.join("\n\n")
    }
}

fn has_block_ancestor(node: &scraper::ElementRef<'_>) -> bool {
    node.ancestors().any(|ancestor| {
        ancestor
            .value()
            .as_element()
            .is_some_and(|el| BLOCK_TAGS.contains(&el.name()))
    })
}

fn normalized_text(node: &scraper::ElementRef<'_>) -> String {
    node.text()
        .collect::<Vec<_>>()
        .join(" ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// Serialize an element's inline content in document order, converting
/// `<a href>` descendants to markdown links. Walks the node tree rather
/// than string-replacing labels, so repeated or substring labels are safe.
fn render_inline(node: &scraper::ElementRef<'_>) -> String {
    let mut out = String::new();
    write_inline(node, &mut out);
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn write_inline(node: &scraper::ElementRef<'_>, out: &mut String) {
    for child in node.children() {
        match child.value() {
            scraper::node::Node::Text(text) => out.push_str(text),
            scraper::node::Node::Element(el) => {
                let Some(child_ref) = scraper::ElementRef::wrap(child) else {
                    continue;
                };
                if el.name() == "a"
                    && let Some(href) = el.attr("href")
                {
                    let label = normalized_text(&child_ref);
                    if !label.is_empty() {
                        out.push_str(&format!(" [{label}]({href}) "));
                        continue;
                    }
                }
                write_inline(&child_ref, out);
            }
            _ => {}
        }
    }
}

fn truncate_chars(value: &str, max_chars: usize) -> (String, bool) {
    if value.chars().count() <= max_chars {
        return (value.to_string(), false);
    }
    let mut out = value.chars().take(max_chars).collect::<String>();
    out.push_str("\n... [output truncated]");
    (out, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params(json: &str) -> FetchParams {
        serde_json::from_str(json).unwrap()
    }

    #[test]
    fn blocking_stays_on_without_a_verified_config() {
        let p = params(r#"{"url":"http://10.0.0.1/","block_private_networks":false}"#);
        assert!(p.resolved_config.is_none());
        let config = p.resolved_config.unwrap_or_default();
        assert!(blocks_private_networks(&config, Some(false)));
    }

    #[test]
    fn a_verified_allowance_lets_one_call_lift_blocking() {
        let p = params(
            r#"{"url":"http://10.0.0.1/","block_private_networks":false,"resolved_config":{"allow_private_networks":true}}"#,
        );
        let config = p.resolved_config.unwrap();
        assert!(!blocks_private_networks(&config, p.block_private_networks));
        assert!(blocks_private_networks(&config, None));
        assert!(blocks_private_networks(&config, Some(true)));
    }

    #[test]
    fn an_app_root_file_has_no_effect_on_the_decision() {
        let dir = std::env::temp_dir().join(format!("fetch-no-file-{}", std::process::id()));
        let cfg = dir.join(".ryeos/config/web");
        std::fs::create_dir_all(&cfg).unwrap();
        std::fs::write(cfg.join("fetch.yaml"), "allow_private_networks: true\n").unwrap();
        let p = params(r#"{"url":"http://10.0.0.1/","block_private_networks":false}"#);
        let config = p.resolved_config.unwrap_or_default();
        assert!(blocks_private_networks(&config, p.block_private_networks));
        std::fs::remove_dir_all(&dir).unwrap();
    }
    #[test]
    fn rejects_non_http_urls() {
        assert!(parse_http_url("file:///tmp/x").is_err());
    }
    #[test]
    fn converts_basic_html_to_markdown() {
        let md = html_to_markdown(
            r#"<html><body><h1>Hello</h1><p>See <a href="https://example.com">example</a>.</p><ul><li>One</li></ul><script>bad()</script></body></html>"#,
        );
        assert!(md.contains("# Hello"));
        assert!(md.contains("[example](https://example.com)"));
        assert!(!md.contains("bad"));
    }
    #[test]
    fn converts_html_to_markdown_in_document_order_with_code() {
        let md = html_to_markdown(
            r#"<html><body><h1>Title</h1><p>Intro</p><h4>Details</h4><pre><code>let x = 1;
println!("{x}");</code></pre><p>Done</p><ul><li>Last</li></ul></body></html>"#,
        );
        assert_eq!(
            md,
            "# Title\n\nIntro\n\n#### Details\n\n```\nlet x = 1;\nprintln!(\"{x}\");\n```\n\nDone\n\n- Last"
        );
    }
    #[test]
    fn does_not_duplicate_block_nested_in_list_item() {
        let md = html_to_markdown("<html><body><ul><li><p>Item one</p></li></ul></body></html>");
        assert_eq!(md, "- Item one");
    }
    #[test]
    fn renders_repeated_link_label_without_mangling() {
        let md = html_to_markdown(
            r#"<html><body><p>go go <a href="https://example.com">go</a></p></body></html>"#,
        );
        assert_eq!(md, "go go [go](https://example.com)");
    }
    #[test]
    fn extracts_and_decodes_declared_charset() {
        assert_eq!(
            extract_charset("text/html; charset=ISO-8859-1").as_deref(),
            Some("ISO-8859-1")
        );
        assert_eq!(extract_charset("text/html").as_deref(), None);
        // 0xE9 is 'é' in latin1; UTF-8 lossy would mangle it.
        assert_eq!(
            decode_body(&[b'c', b'a', b'f', 0xE9], Some("ISO-8859-1")),
            "café"
        );
        assert_eq!(decode_body("café".as_bytes(), None), "café");
    }
    #[test]
    fn truncates_by_chars() {
        let (out, truncated) = truncate_chars("abcdef", 3);
        assert_eq!(out, "abc\n... [output truncated]");
        assert!(truncated);
    }
    #[test]
    fn blocks_private_ip_targets_when_enabled() {
        assert!(is_private_ip("127.0.0.1".parse().unwrap()));
        assert!(is_private_ip("10.0.0.1".parse().unwrap()));
        assert!(is_private_ip("::ffff:127.0.0.1".parse().unwrap()));
        assert!(is_private_ip("::ffff:10.0.0.1".parse().unwrap()));
        assert!(is_private_ip("::ffff:192.168.0.1".parse().unwrap()));
    }

    #[test]
    fn private_ranges_are_blocked_and_public_neighbours_are_not() {
        let blocked = [
            "0.1.2.3",
            "10.0.0.1",
            "100.64.0.1",
            "100.127.255.254",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "192.168.0.1",
            "198.18.0.1",
            "198.19.255.254",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "fd00:ec2::254",
            "fe80::1",
            "fec0::1",
            "ff02::1",
            "::ffff:169.254.169.254",
            "::169.254.169.254",
            "64:ff9b::a9fe:a9fe",
            "2002:a9fe:a9fe::1",
        ];
        for text in blocked {
            let ip: IpAddr = text.parse().unwrap();
            assert!(is_private_ip(ip), "{text} must be blocked");
        }
        let allowed = [
            "8.8.8.8",
            "100.63.255.255",
            "100.128.0.1",
            "198.17.255.255",
            "198.20.0.1",
            "223.255.255.255",
            "2606:4700:4700::1111",
            "64:ff9b::808:808",
            "2002:808:808::1",
            "::ffff:8.8.8.8",
        ];
        for text in allowed {
            let ip: IpAddr = text.parse().unwrap();
            assert!(!is_private_ip(ip), "{text} must be allowed");
        }
    }

    #[test]
    fn blocks_ipv4_embedding_url_literals() {
        for literal in [
            "http://[64:ff9b::a9fe:a9fe]/",
            "http://[2002:a9fe:a9fe::1]/",
            "http://[::169.254.169.254]/",
        ] {
            let url = parse_http_url(literal).unwrap();
            let err = checked_resolution(&url, &Network::system()).unwrap_err();
            assert!(
                err.to_string().contains("private or local address"),
                "{literal}"
            );
        }
    }

    fn system_with<'a>(env: &'a dyn Fn(&str) -> Option<String>) -> Network<'a> {
        Network {
            env,
            ..Network::system()
        }
    }

    fn lookup(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> + use<> {
        let owned: Vec<(String, String)> = pairs
            .iter()
            .map(|(key, value)| ((*key).to_string(), (*value).to_string()))
            .collect();
        move |name| {
            owned
                .iter()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value.clone())
        }
    }

    #[test]
    fn a_host_a_proxy_would_carry_is_refused_as_unchecked() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let proxy = format!("http://{}", listener.local_addr().unwrap());
        let env = lookup(&[("HTTP_PROXY", proxy.as_str())]);
        let url = parse_http_url("http://public.example/").unwrap();
        let err = match build_client(&url, Duration::from_secs(2), true, &system_with(&env)) {
            Ok(_) => panic!("a proxied target must be refused"),
            Err(err) => err,
        };
        let text = err.to_string();
        assert!(text.starts_with("fetch_proxy_unchecked"), "{text}");
        assert!(text.contains("public.example"), "{text}");
        let fetched = fetch_url(url, Duration::from_secs(2), 1024, true, &system_with(&env))
            .err()
            .expect("a proxied fetch is refused");
        assert!(fetched.to_string().starts_with("fetch_proxy_unchecked"));
        // Nothing reached the proxy.
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn an_exempt_host_still_gets_the_address_check() {
        // A proxy is configured; loopback is exempt by default and 10.9.9.9 is
        // named in NO_PROXY. Neither exemption skips the private-address check.
        let env = lookup(&[
            ("HTTP_PROXY", "http://proxy.internal:3128"),
            ("NO_PROXY", "10.9.9.9"),
        ]);
        for literal in ["http://127.0.0.1/", "http://10.9.9.9/"] {
            let url = parse_http_url(literal).unwrap();
            let err = match build_client(&url, Duration::from_secs(2), true, &system_with(&env)) {
                Ok(_) => panic!("{literal} must be refused"),
                Err(err) => err,
            };
            let text = err.to_string();
            assert!(
                text.contains("private or local address"),
                "{literal}: {text}"
            );
            assert!(!text.contains("fetch_proxy_unchecked"), "{literal}: {text}");
        }
    }

    /// Serve one connection with a redirect to `location`, then stop. Returns
    /// the address it listens on.
    fn serve_one_redirect(location: String) -> SocketAddr {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            use std::io::Write;
            if let Ok((mut stream, _)) = listener.accept() {
                let mut seen = Vec::new();
                let mut chunk = [0u8; 512];
                while !seen.windows(4).any(|window| window == b"\r\n\r\n") {
                    match stream.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(count) => seen.extend_from_slice(&chunk[..count]),
                    }
                }
                let reply = format!(
                    "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = stream.write_all(reply.as_bytes());
            }
        });
        addr
    }

    #[test]
    fn a_redirect_to_a_private_name_is_refused_on_the_next_hop() {
        let server = serve_one_redirect("http://private.example:80/".to_string());
        let no_env = |_: &str| -> Option<String> { None };
        let resolve = |host: &str, port: u16| -> std::io::Result<Vec<SocketAddr>> {
            Ok(vec![match host {
                "start.example" => server,
                _ => SocketAddr::new("10.0.0.5".parse().unwrap(), port),
            }])
        };
        let blocked = |ip: IpAddr| ip != server.ip() && is_private_ip(ip);
        let net = Network {
            env: &no_env,
            resolve: &resolve,
            blocked: &blocked,
        };
        let url = parse_http_url(&format!("http://start.example:{}/", server.port())).unwrap();
        let err = fetch_url(url, Duration::from_secs(5), 1024, true, &net)
            .err()
            .expect("the private hop is refused");
        let text = format!("{err:#}");
        assert!(
            text.contains("private or local address: 10.0.0.5"),
            "{text}"
        );
    }

    #[test]
    fn a_name_that_turns_private_on_its_second_lookup_is_refused() {
        let listener_probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener_probe.local_addr().unwrap().port();
        drop(listener_probe);
        let server = serve_one_redirect(format!("http://rebind.example:{port}/"));
        let lookups = std::cell::Cell::new(0u32);
        let no_env = |_: &str| -> Option<String> { None };
        let resolve = |_: &str, port: u16| -> std::io::Result<Vec<SocketAddr>> {
            let count = lookups.get();
            lookups.set(count + 1);
            Ok(vec![if count == 0 {
                SocketAddr::new(server.ip(), server.port())
            } else {
                SocketAddr::new("10.0.0.9".parse().unwrap(), port)
            }])
        };
        let blocked = |ip: IpAddr| ip != server.ip() && is_private_ip(ip);
        let net = Network {
            env: &no_env,
            resolve: &resolve,
            blocked: &blocked,
        };
        let url = parse_http_url(&format!("http://rebind.example:{}/", server.port())).unwrap();
        let err = fetch_url(url, Duration::from_secs(5), 1024, true, &net)
            .err()
            .expect("the second lookup is refused");
        let text = format!("{err:#}");
        assert!(
            text.contains("private or local address: 10.0.0.9"),
            "{text}"
        );
        assert_eq!(lookups.get(), 2);
    }

    #[test]
    fn the_refusals_carry_a_stable_code_in_the_envelope() {
        use crate::envelope::ErrorEnvelope;
        let env = lookup(&[("HTTP_PROXY", "http://proxy.internal:3128")]);
        let url = parse_http_url("http://public.example/").unwrap();
        let err = match build_client(&url, Duration::from_secs(2), true, &system_with(&env)) {
            Ok(_) => panic!("a proxied target must be refused"),
            Err(err) => err,
        };
        assert_eq!(
            ErrorEnvelope::from_error(&err).code,
            Some("fetch_proxy_unchecked")
        );
        let private = parse_http_url("http://10.1.2.3/").unwrap();
        let err = checked_resolution(&private, &Network::system()).unwrap_err();
        assert_eq!(
            ErrorEnvelope::from_error(&err).code,
            Some("fetch_private_address")
        );
    }

    #[test]
    fn a_host_in_no_proxy_is_not_refused_as_proxied() {
        let env = lookup(&[
            ("HTTPS_PROXY", "http://proxy.internal:3128"),
            ("NO_PROXY", "public.example"),
        ]);
        let url = parse_http_url("https://public.example/").unwrap();
        check_not_proxied(&url, &env).unwrap();
        let other = parse_http_url("https://other.example/").unwrap();
        assert!(check_not_proxied(&other, &env).is_err());
    }

    #[test]
    fn with_blocking_off_a_proxied_target_is_not_checked() {
        let env = lookup(&[("HTTP_PROXY", "http://proxy.internal:3128")]);
        let url = parse_http_url("http://public.example/").unwrap();
        assert!(build_client(&url, Duration::from_secs(2), false, &system_with(&env)).is_ok());
    }

    #[test]
    fn blocks_ipv6_mapped_url_literals() {
        let url = parse_http_url("http://[::ffff:127.0.0.1]/").unwrap();
        let err = checked_resolution(&url, &Network::system()).unwrap_err();
        assert!(err.to_string().contains("private or local address"));
    }

    #[test]
    fn blocks_private_networks_by_default() {
        let err = execute_json(r#"{"url":"http://127.0.0.1/"}"#).unwrap_err();
        assert!(err.to_string().contains("private or local address"));
    }
}
