//! Output formatting for trace data.

use chrono::{DateTime, Utc};
use serde::Serialize;
use std::net::IpAddr;
use trippy_core::{Extension, MplsLabelStackMember, ProbeStatus, Round, Tracer};

use crate::config::{DnsResolveMethod, Protocol, ResolvedTarget};

/// A single hop entry for the database.
///
/// Uniquely identified by: (hostname, source_addr, target, round, sequence)
#[derive(Debug, Clone, Serialize)]
pub struct HopEntry {
    /// Timestamp when this hop was recorded.
    pub timestamp: DateTime<Utc>,
    /// The hostname of the system running the tracer.
    pub hostname: String,
    /// The source IP address used for tracing.
    pub source_addr: IpAddr,
    /// The target being traced (original host string).
    pub target: String,
    /// The resolved IP address of the target.
    pub target_addr: IpAddr,
    /// The DNS resolver used.
    pub resolver: DnsResolveMethod,
    /// The protocol used for tracing.
    pub protocol: Protocol,
    /// The round number.
    pub round: usize,
    /// The sequence number.
    pub sequence: u16,
    /// The trace identifier.
    pub trace_id: u16,
    /// The source port (UDP/TCP only).
    pub src_port: u16,
    /// The destination port (UDP/TCP only).
    pub dest_port: u16,
    /// The TTL for this hop.
    pub ttl: u8,
    /// The IP address that responded (if any).
    pub hop_addr: Option<IpAddr>,
    /// Round-trip time in microseconds (if response received).
    pub rtt_us: Option<u64>,
    /// The type of ICMP response.
    pub icmp_type: Option<String>,
    /// Type of Service (DSCP + ECN) from the response.
    pub tos: Option<u8>,
    /// Expected UDP checksum (for UDP tracing).
    pub expected_udp_checksum: Option<u16>,
    /// Actual UDP checksum (for UDP tracing).
    pub actual_udp_checksum: Option<u16>,
    /// ICMP extensions (MPLS labels, etc.).
    pub extensions: Option<Vec<IcmpExtension>>,
    /// The status of this probe.
    pub status: String,
    /// Whether this hop reached the target.
    pub is_target: bool,
}

/// ICMP extension data.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type")]
pub enum IcmpExtension {
    /// MPLS label stack.
    Mpls { labels: Vec<MplsLabel> },
    /// Unknown extension.
    Unknown {
        class_num: u8,
        class_subtype: u8,
        bytes: Vec<u8>,
    },
}

/// MPLS label information.
#[derive(Debug, Clone, Serialize)]
pub struct MplsLabel {
    pub label: u32,
    pub exp: u8,
    pub bos: u8,
    pub ttl: u8,
}

impl From<&MplsLabelStackMember> for MplsLabel {
    fn from(m: &MplsLabelStackMember) -> Self {
        Self {
            label: m.label,
            exp: m.exp,
            bos: m.bos,
            ttl: m.ttl,
        }
    }
}

impl HopEntry {
    /// Serialize to JSON string.
    pub fn to_json(&self) -> serde_json::Result<String> {
        serde_json::to_string(self)
    }
}

/// Context for creating hop entries.
#[derive(Debug, Clone)]
pub struct HopContext {
    pub hostname: String,
    pub source_addr: IpAddr,
    pub target: String,
    pub target_addr: IpAddr,
    pub resolver: DnsResolveMethod,
    pub protocol: Protocol,
}

impl HopContext {
    /// Create context from config and tracer.
    pub fn new(target: &ResolvedTarget, target_addr: IpAddr, tracer: &Tracer) -> Option<Self> {
        let hostname = hostname::get()
            .map(|h| h.to_string_lossy().to_string())
            .unwrap_or_else(|_| "unknown".to_string());

        // source_addr is only available after tracer starts
        let source_addr = tracer.source_addr()?;

        Some(Self {
            hostname,
            source_addr,
            target: target.host.clone(),
            target_addr,
            resolver: target.dns.dns_resolve_method.unwrap_or_default(),
            protocol: target.strategy.protocol.unwrap_or_default(),
        })
    }

    /// Create hop entries from a round.
    pub fn entries_from_round(&self, round: &Round<'_>) -> Vec<HopEntry> {
        let timestamp = Utc::now();

        round
            .probes
            .iter()
            .filter_map(|probe| self.entry_from_probe(probe, timestamp))
            .collect()
    }

    fn entry_from_probe(&self, probe: &ProbeStatus, timestamp: DateTime<Utc>) -> Option<HopEntry> {
        match probe {
            ProbeStatus::NotSent | ProbeStatus::Skipped => None,
            ProbeStatus::Awaited(p) => Some(HopEntry {
                timestamp,
                hostname: self.hostname.clone(),
                source_addr: self.source_addr,
                target: self.target.clone(),
                target_addr: self.target_addr,
                resolver: self.resolver,
                protocol: self.protocol,
                round: p.round.0,
                sequence: p.sequence.0,
                trace_id: p.identifier.0,
                src_port: p.src_port.0,
                dest_port: p.dest_port.0,
                ttl: p.ttl.0,
                hop_addr: None,
                rtt_us: None,
                icmp_type: None,
                tos: None,
                expected_udp_checksum: None,
                actual_udp_checksum: None,
                extensions: None,
                status: "awaited".to_string(),
                is_target: false,
            }),
            ProbeStatus::Failed(p) => Some(HopEntry {
                timestamp,
                hostname: self.hostname.clone(),
                source_addr: self.source_addr,
                target: self.target.clone(),
                target_addr: self.target_addr,
                resolver: self.resolver,
                protocol: self.protocol,
                round: p.round.0,
                sequence: p.sequence.0,
                trace_id: p.identifier.0,
                src_port: p.src_port.0,
                dest_port: p.dest_port.0,
                ttl: p.ttl.0,
                hop_addr: None,
                rtt_us: None,
                icmp_type: None,
                tos: None,
                expected_udp_checksum: None,
                actual_udp_checksum: None,
                extensions: None,
                status: "failed".to_string(),
                is_target: false,
            }),
            ProbeStatus::Complete(p) => {
                let rtt = p
                    .received
                    .duration_since(p.sent)
                    .ok()
                    .map(|d| d.as_micros() as u64);

                let (icmp_type, is_target) = match p.icmp_packet_type {
                    trippy_core::IcmpPacketType::TimeExceeded(code) => {
                        (Some(format!("time_exceeded({})", code.0)), false)
                    }
                    trippy_core::IcmpPacketType::EchoReply(code) => {
                        (Some(format!("echo_reply({})", code.0)), true)
                    }
                    trippy_core::IcmpPacketType::Unreachable(code) => {
                        (Some(format!("unreachable({})", code.0)), true)
                    }
                    trippy_core::IcmpPacketType::NotApplicable => (None, true),
                };

                let extensions = p.extensions.as_ref().map(|exts| {
                    exts.extensions
                        .iter()
                        .map(|ext| match ext {
                            Extension::Mpls(mpls) => IcmpExtension::Mpls {
                                labels: mpls.members.iter().map(MplsLabel::from).collect(),
                            },
                            Extension::Unknown(unk) => IcmpExtension::Unknown {
                                class_num: unk.class_num,
                                class_subtype: unk.class_subtype,
                                bytes: unk.bytes.clone(),
                            },
                        })
                        .collect()
                });

                Some(HopEntry {
                    timestamp,
                    hostname: self.hostname.clone(),
                    source_addr: self.source_addr,
                    target: self.target.clone(),
                    target_addr: self.target_addr,
                    resolver: self.resolver,
                    protocol: self.protocol,
                    round: p.round.0,
                    sequence: p.sequence.0,
                    trace_id: p.identifier.0,
                    src_port: p.src_port.0,
                    dest_port: p.dest_port.0,
                    ttl: p.ttl.0,
                    hop_addr: Some(p.host),
                    rtt_us: rtt,
                    icmp_type,
                    tos: p.tos.map(|t| t.0),
                    expected_udp_checksum: p.expected_udp_checksum.map(|c| c.0),
                    actual_udp_checksum: p.actual_udp_checksum.map(|c| c.0),
                    extensions,
                    status: "complete".to_string(),
                    is_target,
                })
            }
        }
    }
}
