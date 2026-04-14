#![allow(dead_code)] // TODO: Remove when logging and DNS are implemented

//! Configuration for trippyd.
//!
//! This module provides TOML-based configuration with:
//! - `[trippy]` section for general daemon settings
//! - `[strategy]` section for default tracing strategy
//! - `[dns]` section for default DNS settings
//! - `[[targets]]` array with optional per-target overrides

use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::path::Path;
use std::time::Duration;
use trippy_core::{Builder, IcmpExtensionParseMode, PortDirection, PrivilegeMode, Tracer};

// ============================================================================
// Configuration File Structure
// ============================================================================

/// Configuration file structure.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct ConfigFile {
    /// General trippy daemon settings.
    pub trippy: Option<TrippyConfig>,
    /// Default tracing strategy (applies to all targets unless overridden).
    pub strategy: Option<StrategyConfig>,
    /// Default DNS settings (applies to all targets unless overridden).
    pub dns: Option<DnsConfig>,
    /// Target definitions.
    #[serde(default)]
    pub targets: Vec<TargetConfig>,
}

impl ConfigFile {
    /// Load configuration from a file path.
    pub fn load<P: AsRef<Path>>(path: P) -> anyhow::Result<Self> {
        let content = std::fs::read_to_string(path.as_ref())?;
        let config: ConfigFile = toml::from_str(&content)?;
        Ok(config)
    }

    /// Get the privilege mode from config.
    pub fn privilege_mode(&self) -> PrivilegeMode {
        let unprivileged = self
            .trippy
            .as_ref()
            .and_then(|t| t.unprivileged)
            .unwrap_or(false);

        if unprivileged {
            PrivilegeMode::Unprivileged
        } else {
            PrivilegeMode::Privileged
        }
    }

    /// Resolve all targets, merging defaults with per-target overrides.
    /// Each target gets a unique trace_id to avoid conflicts.
    pub fn resolve_targets(&self) -> Vec<ResolvedTarget> {
        let default_strategy = self.strategy.clone().unwrap_or_default();
        let default_dns = self.dns.clone().unwrap_or_default();

        self.targets
            .iter()
            .enumerate()
            .map(|(index, target)| {
                let strategy = merge_strategy(&default_strategy, target.strategy.as_ref());
                let dns = merge_dns(&default_dns, target.dns.as_ref());

                ResolvedTarget {
                    host: target.host.clone(),
                    trace_id: (index as u16).wrapping_add(1000), // Unique ID per target
                    strategy,
                    dns,
                }
            })
            .collect()
    }
}

// ============================================================================
// Section Configs
// ============================================================================

/// General trippy daemon configuration.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct TrippyConfig {
    /// Trace without requiring elevated privileges.
    pub unprivileged: Option<bool>,
    /// How to format log data.
    pub log_format: Option<LogFormat>,
    /// The debug log filter.
    pub log_filter: Option<String>,
    /// How to log event spans.
    pub log_span_events: Option<LogSpanEvents>,
    /// Path to the InfluxDB configuration file.
    pub influxdb_config_path: Option<String>,
}

impl Default for TrippyConfig {
    fn default() -> Self {
        Self {
            unprivileged: Some(false),
            log_format: Some(LogFormat::Pretty),
            log_filter: Some(String::from("trippy=debug")),
            log_span_events: Some(LogSpanEvents::Off),
            influxdb_config_path: None,
        }
    }
}

/// Tracing strategy configuration.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct StrategyConfig {
    /// The tracing protocol.
    pub protocol: Option<Protocol>,
    /// The address family.
    pub addr_family: Option<AddressFamily>,
    /// The target port (TCP & UDP only).
    pub target_port: Option<u16>,
    /// The source port (TCP & UDP only).
    pub source_port: Option<u16>,
    /// The source IP address.
    #[serde(default, deserialize_with = "deser_optional_ip")]
    pub source_address: Option<IpAddr>,
    /// The network interface.
    pub interface: Option<String>,
    /// The minimum duration of every round.
    #[serde(default, deserialize_with = "deser_optional_duration")]
    pub min_round_duration: Option<Duration>,
    /// The maximum duration of every round.
    #[serde(default, deserialize_with = "deser_optional_duration")]
    pub max_round_duration: Option<Duration>,
    /// The round grace period.
    #[serde(default, deserialize_with = "deser_optional_duration")]
    pub grace_duration: Option<Duration>,
    /// The initial sequence number.
    pub initial_sequence: Option<u16>,
    /// The Equal-cost Multi-Path routing strategy (UDP only).
    pub multipath_strategy: Option<MultipathStrategy>,
    /// The maximum number of in-flight ICMP echo requests.
    pub max_inflight: Option<u8>,
    /// The TTL to start from.
    pub first_ttl: Option<u8>,
    /// The maximum number of TTL hops.
    pub max_ttl: Option<u8>,
    /// The size of IP packet to send.
    pub packet_size: Option<u16>,
    /// The repeating pattern in the payload of the ICMP packet.
    pub payload_pattern: Option<u8>,
    /// The TOS IP header value (IPv4 only).
    pub tos: Option<u8>,
    /// Whether to parse ICMP extensions.
    pub icmp_extensions: Option<bool>,
    /// The socket read timeout.
    #[serde(default, deserialize_with = "deser_optional_duration")]
    pub read_timeout: Option<Duration>,
    /// The maximum number of samples to record per hop.
    pub max_samples: Option<usize>,
    /// The maximum number of flows to record.
    pub max_flows: Option<usize>,
}

/// DNS configuration.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct DnsConfig {
    /// How DNS queries are resolved.
    pub dns_resolve_method: Option<DnsResolveMethod>,
    /// Trace to all IPs resolved from DNS lookup (ICMP only).
    pub dns_resolve_all: Option<bool>,
    /// Whether to lookup AS information.
    pub dns_lookup_as_info: Option<bool>,
    /// The maximum time to wait to perform DNS queries.
    #[serde(default, deserialize_with = "deser_optional_duration")]
    pub dns_timeout: Option<Duration>,
    /// The time-to-live (TTL) for DNS entries.
    #[serde(default, deserialize_with = "deser_optional_duration")]
    pub dns_ttl: Option<Duration>,
}

/// Target configuration with optional overrides.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct TargetConfig {
    /// The target host (IP address or hostname).
    pub host: String,
    /// Optional strategy override for this target.
    pub strategy: Option<StrategyConfig>,
    /// Optional DNS override for this target.
    pub dns: Option<DnsConfig>,
}

// ============================================================================
// Resolved Target
// ============================================================================

/// A resolved target with merged configuration.
#[derive(Debug, Clone)]
pub struct ResolvedTarget {
    /// The target host (original string, for DNS resolution).
    pub host: String,
    /// Unique trace identifier for this target.
    pub trace_id: u16,
    /// The merged strategy configuration.
    pub strategy: StrategyConfig,
    /// The merged DNS configuration.
    pub dns: DnsConfig,
}

impl ResolvedTarget {
    /// Build a trippy-core Tracer from this resolved target.
    pub fn build_tracer(
        &self,
        addr: IpAddr,
        privilege_mode: PrivilegeMode,
    ) -> anyhow::Result<Tracer> {
        let s = &self.strategy;

        let protocol: trippy_core::Protocol = s.protocol.unwrap_or_default().into();
        let multipath: trippy_core::MultipathStrategy =
            s.multipath_strategy.unwrap_or_default().into();

        let port_direction = match (protocol, s.source_port, s.target_port) {
            (trippy_core::Protocol::Icmp, _, _) => PortDirection::None,
            (trippy_core::Protocol::Udp, None, None) => PortDirection::new_fixed_src(33434),
            (trippy_core::Protocol::Udp, Some(src), None) => PortDirection::new_fixed_src(src),
            (trippy_core::Protocol::Udp, None, Some(dest)) => PortDirection::new_fixed_dest(dest),
            (trippy_core::Protocol::Udp, Some(src), Some(dest)) => {
                PortDirection::new_fixed_both(src, dest)
            }
            (trippy_core::Protocol::Tcp, None, None) => PortDirection::new_fixed_dest(80),
            (trippy_core::Protocol::Tcp, Some(src), None) => PortDirection::new_fixed_src(src),
            (trippy_core::Protocol::Tcp, None, Some(dest)) => PortDirection::new_fixed_dest(dest),
            (trippy_core::Protocol::Tcp, Some(src), Some(dest)) => {
                PortDirection::new_fixed_both(src, dest)
            }
        };

        let icmp_ext_mode = if s.icmp_extensions.unwrap_or(false) {
            IcmpExtensionParseMode::Enabled
        } else {
            IcmpExtensionParseMode::Disabled
        };

        let tracer = Builder::new(addr)
            .privilege_mode(privilege_mode)
            .protocol(protocol)
            .trace_identifier(self.trace_id)
            .multipath_strategy(multipath)
            .port_direction(port_direction)
            .source_addr(s.source_address)
            .interface(s.interface.clone())
            .first_ttl(s.first_ttl.unwrap_or(1))
            .max_ttl(s.max_ttl.unwrap_or(64))
            .min_round_duration(s.min_round_duration.unwrap_or(Duration::from_secs(1)))
            .max_round_duration(s.max_round_duration.unwrap_or(Duration::from_secs(1)))
            .grace_duration(s.grace_duration.unwrap_or(Duration::from_millis(100)))
            .max_inflight(s.max_inflight.unwrap_or(24))
            .initial_sequence(s.initial_sequence.unwrap_or(33434))
            .packet_size(s.packet_size.unwrap_or(84))
            .payload_pattern(s.payload_pattern.unwrap_or(0))
            .tos(s.tos.unwrap_or(0))
            .icmp_extension_parse_mode(icmp_ext_mode)
            .read_timeout(s.read_timeout.unwrap_or(Duration::from_millis(10)))
            .max_samples(s.max_samples.unwrap_or(256))
            .max_flows(s.max_flows.unwrap_or(64))
            .build()?;

        Ok(tracer)
    }
}

// ============================================================================
// Enums
// ============================================================================

/// The tracing protocol.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Protocol {
    #[default]
    Icmp,
    Udp,
    Tcp,
}

impl From<Protocol> for trippy_core::Protocol {
    fn from(p: Protocol) -> Self {
        match p {
            Protocol::Icmp => Self::Icmp,
            Protocol::Udp => Self::Udp,
            Protocol::Tcp => Self::Tcp,
        }
    }
}

/// The address family.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum AddressFamily {
    Ipv4,
    Ipv6,
    #[serde(rename = "ipv6-then-ipv4")]
    Ipv6ThenIpv4,
    #[default]
    #[serde(rename = "ipv4-then-ipv6")]
    Ipv4ThenIpv6,
    System,
}

/// The Equal-cost Multi-Path routing strategy.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum MultipathStrategy {
    #[default]
    Classic,
    Paris,
    Dublin,
}

impl From<MultipathStrategy> for trippy_core::MultipathStrategy {
    fn from(s: MultipathStrategy) -> Self {
        match s {
            MultipathStrategy::Classic => Self::Classic,
            MultipathStrategy::Paris => Self::Paris,
            MultipathStrategy::Dublin => Self::Dublin,
        }
    }
}

/// How DNS queries are resolved.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum DnsResolveMethod {
    #[default]
    System,
    Resolv,
    Google,
    Cloudflare,
}

/// How to format log data.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum LogFormat {
    Compact,
    #[default]
    Pretty,
    Json,
    Chrome,
}

/// How to log event spans.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum LogSpanEvents {
    #[default]
    Off,
    Active,
    Full,
}

// ============================================================================
// Merge Helpers
// ============================================================================

/// Merge default strategy with target-specific overrides.
fn merge_strategy(default: &StrategyConfig, target: Option<&StrategyConfig>) -> StrategyConfig {
    match target {
        None => default.clone(),
        Some(t) => StrategyConfig {
            protocol: t.protocol.or(default.protocol),
            addr_family: t.addr_family.or(default.addr_family),
            target_port: t.target_port.or(default.target_port),
            source_port: t.source_port.or(default.source_port),
            source_address: t.source_address.or(default.source_address),
            interface: t.interface.clone().or_else(|| default.interface.clone()),
            min_round_duration: t.min_round_duration.or(default.min_round_duration),
            max_round_duration: t.max_round_duration.or(default.max_round_duration),
            grace_duration: t.grace_duration.or(default.grace_duration),
            initial_sequence: t.initial_sequence.or(default.initial_sequence),
            multipath_strategy: t.multipath_strategy.or(default.multipath_strategy),
            max_inflight: t.max_inflight.or(default.max_inflight),
            first_ttl: t.first_ttl.or(default.first_ttl),
            max_ttl: t.max_ttl.or(default.max_ttl),
            packet_size: t.packet_size.or(default.packet_size),
            payload_pattern: t.payload_pattern.or(default.payload_pattern),
            tos: t.tos.or(default.tos),
            icmp_extensions: t.icmp_extensions.or(default.icmp_extensions),
            read_timeout: t.read_timeout.or(default.read_timeout),
            max_samples: t.max_samples.or(default.max_samples),
            max_flows: t.max_flows.or(default.max_flows),
        },
    }
}

/// Merge default DNS config with target-specific overrides.
fn merge_dns(default: &DnsConfig, target: Option<&DnsConfig>) -> DnsConfig {
    match target {
        None => default.clone(),
        Some(t) => DnsConfig {
            dns_resolve_method: t.dns_resolve_method.or(default.dns_resolve_method),
            dns_resolve_all: t.dns_resolve_all.or(default.dns_resolve_all),
            dns_lookup_as_info: t.dns_lookup_as_info.or(default.dns_lookup_as_info),
            dns_timeout: t.dns_timeout.or(default.dns_timeout),
            dns_ttl: t.dns_ttl.or(default.dns_ttl),
        },
    }
}

// ============================================================================
// Custom Deserializers
// ============================================================================

fn deser_optional_duration<'de, D>(deserializer: D) -> Result<Option<Duration>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let s: Option<String> = Option::deserialize(deserializer)?;
    match s {
        Some(s) => humantime::parse_duration(&s)
            .map(Some)
            .map_err(serde::de::Error::custom),
        None => Ok(None),
    }
}

fn deser_optional_ip<'de, D>(deserializer: D) -> Result<Option<IpAddr>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let s: Option<String> = Option::deserialize(deserializer)?;
    match s {
        Some(s) => s.parse().map(Some).map_err(serde::de::Error::custom),
        None => Ok(None),
    }
}
