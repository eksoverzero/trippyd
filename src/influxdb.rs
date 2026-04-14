//! InfluxDB integration for trace data.

use crate::output::HopEntry;
use anyhow::Result;
use influxdb2::Client;
use influxdb2::models::DataPoint;
use serde::Deserialize;
use std::path::Path;
use std::sync::Arc;
use tokio::sync::mpsc;

/// InfluxDB configuration from file (all fields optional to allow env override).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct InfluxDbConfigFile {
    url: Option<String>,
    org: Option<String>,
    bucket: Option<String>,
    token: Option<String>,
    measurement: Option<String>,
}

/// Resolved InfluxDB configuration.
#[derive(Debug, Clone)]
pub struct InfluxDbConfig {
    /// The InfluxDB server URL.
    pub url: String,
    /// The organization name.
    pub org: String,
    /// The bucket name.
    pub bucket: String,
    /// The authentication token.
    pub token: String,
    /// The measurement name for hop data.
    pub measurement: String,
}

impl InfluxDbConfig {
    /// Load configuration from file, with environment variable overrides.
    ///
    /// Environment variables:
    /// - INFLUXDB_URL: InfluxDB server URL
    /// - INFLUXDB_ORG: Organization name
    /// - INFLUXDB_BUCKET: Bucket name
    /// - INFLUXDB_TOKEN: Authentication token
    /// - INFLUXDB_MEASUREMENT: Measurement name
    pub fn load<P: AsRef<Path>>(path: P) -> Result<Self> {
        // Load file config (or use defaults if file doesn't exist)
        let file_config: InfluxDbConfigFile = match std::fs::read_to_string(path.as_ref()) {
            Ok(content) => toml::from_str(&content)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                eprintln!(
                    "InfluxDB config file not found at {}, using environment variables only",
                    path.as_ref().display()
                );
                InfluxDbConfigFile::default()
            }
            Err(e) => return Err(e.into()),
        };

        // Resolve each field: env var > file config > error
        let url = Self::resolve_field("INFLUXDB_URL", file_config.url, "url")?;
        let org = Self::resolve_field("INFLUXDB_ORG", file_config.org, "org")?;
        let bucket = Self::resolve_field("INFLUXDB_BUCKET", file_config.bucket, "bucket")?;
        let token = Self::resolve_token(file_config.token)?;
        let measurement = std::env::var("INFLUXDB_MEASUREMENT")
            .ok()
            .or(file_config.measurement)
            .unwrap_or_else(|| "traceroute".to_string());

        Ok(Self {
            url,
            org,
            bucket,
            token,
            measurement,
        })
    }

    fn resolve_field(
        env_var: &str,
        file_value: Option<String>,
        field_name: &str,
    ) -> Result<String> {
        std::env::var(env_var).ok().or(file_value).ok_or_else(|| {
            anyhow::anyhow!(
                "InfluxDB {} is required (set {} env var or {} in config file)",
                field_name,
                env_var,
                field_name
            )
        })
    }

    fn resolve_token(file_value: Option<String>) -> Result<String> {
        // First check env var directly
        if let Ok(token) = std::env::var("INFLUXDB_TOKEN") {
            return Ok(token);
        }

        // Then check file value
        match file_value {
            Some(token) => {
                // If file value starts with $, it's a reference to an env var
                if let Some(var_name) = token.strip_prefix('$') {
                    std::env::var(var_name).map_err(|_| {
                        anyhow::anyhow!(
                            "Environment variable {} not set (referenced by token in config file)",
                            var_name
                        )
                    })
                } else {
                    Ok(token)
                }
            }
            None => Err(anyhow::anyhow!(
                "InfluxDB token is required (set INFLUXDB_TOKEN env var or token in config file)"
            )),
        }
    }
}

/// InfluxDB writer that batches and sends hop entries.
pub struct InfluxDbWriter {
    tx: mpsc::Sender<HopEntry>,
}

impl InfluxDbWriter {
    /// Create a new InfluxDB writer and spawn the background task.
    pub async fn new(
        config: &InfluxDbConfig,
        runtime: Arc<tokio::runtime::Runtime>,
    ) -> Result<Self> {
        let url = config.url.clone();
        let bucket = config.bucket.clone();
        let measurement = config.measurement.clone();

        let client = Client::new(&config.url, &config.org, &config.token);

        // Test connection by checking health
        client
            .health()
            .await
            .map_err(|e| anyhow::anyhow!("Failed to connect to InfluxDB at {}: {}", url, e))?;

        println!("Connected to InfluxDB at {}", url);

        let (tx, rx) = mpsc::channel::<HopEntry>(1000);

        // Spawn background writer task
        runtime.spawn(async move {
            Self::writer_loop(rx, client, bucket, measurement).await;
        });

        Ok(Self { tx })
    }

    /// Send a hop entry to be written to InfluxDB.
    pub fn write(&self, entry: HopEntry) -> Result<()> {
        self.tx
            .blocking_send(entry)
            .map_err(|e| anyhow::anyhow!("Failed to send to InfluxDB writer: {}", e))
    }

    async fn writer_loop(
        mut rx: mpsc::Receiver<HopEntry>,
        client: Client,
        bucket: String,
        measurement: String,
    ) {
        let mut batch: Vec<DataPoint> = Vec::with_capacity(100);

        loop {
            tokio::select! {
                entry = rx.recv() => {
                    match entry {
                        Some(entry) => {
                            match Self::entry_to_datapoint(&entry, &measurement) {
                                Ok(point) => batch.push(point),
                                Err(e) => eprintln!("Failed to create datapoint: {}", e),
                            }

                            if batch.len() >= 100 {
                                Self::flush_batch(&client, &bucket, &mut batch).await;
                            }
                        }
                        None => {
                            Self::flush_batch(&client, &bucket, &mut batch).await;
                            break;
                        }
                    }
                }
                _ = tokio::time::sleep(tokio::time::Duration::from_millis(100)) => {
                    if !batch.is_empty() {
                        Self::flush_batch(&client, &bucket, &mut batch).await;
                    }
                }
            }
        }
    }

    async fn flush_batch(client: &Client, bucket: &str, batch: &mut Vec<DataPoint>) {
        if batch.is_empty() {
            return;
        }

        let points: Vec<DataPoint> = batch.drain(..).collect();

        if let Err(e) = client.write(bucket, futures::stream::iter(points)).await {
            eprintln!("Failed to write to InfluxDB: {}", e);
        }
    }

    fn entry_to_datapoint(entry: &HopEntry, measurement: &str) -> Result<DataPoint> {
        // Determine if this probe was lost
        let is_loss = entry.status == "awaited" || entry.status == "failed";

        let mut builder = DataPoint::builder(measurement)
            // Tags (for filtering/grouping)
            .tag("hostname", &entry.hostname)
            .tag("source_addr", entry.source_addr.to_string())
            .tag("target", &entry.target)
            .tag("target_addr", entry.target_addr.to_string())
            .tag("protocol", format!("{:?}", entry.protocol).to_lowercase())
            .tag("resolver", format!("{:?}", entry.resolver).to_lowercase())
            .tag("status", &entry.status)
            .tag("ttl", entry.ttl.to_string())
            // Fields (actual data)
            .field("round", entry.round as i64)
            .field("sequence", entry.sequence as i64)
            .field("trace_id", entry.trace_id as i64)
            .field("src_port", entry.src_port as i64)
            .field("dest_port", entry.dest_port as i64)
            .field("is_target", entry.is_target)
            .field("loss", if is_loss { 1i64 } else { 0i64 });

        if let Some(hop_addr) = entry.hop_addr {
            builder = builder.tag("hop_addr", hop_addr.to_string());
        }

        if let Some(rtt_us) = entry.rtt_us {
            builder = builder.field("rtt_us", rtt_us as i64);
        }

        if let Some(ref icmp_type) = entry.icmp_type {
            builder = builder.field("icmp_type", icmp_type.clone());
        }

        if let Some(tos) = entry.tos {
            builder = builder.field("tos", tos as i64);
        }

        if let Some(expected) = entry.expected_udp_checksum {
            builder = builder.field("expected_udp_checksum", expected as i64);
        }

        if let Some(actual) = entry.actual_udp_checksum {
            builder = builder.field("actual_udp_checksum", actual as i64);
        }

        if let Some(ref extensions) = entry.extensions {
            if let Ok(ext_json) = serde_json::to_string(extensions) {
                builder = builder.field("extensions", ext_json);
            }
        }

        builder = builder.timestamp(entry.timestamp.timestamp_nanos_opt().unwrap_or(0));

        builder
            .build()
            .map_err(|e| anyhow::anyhow!("Failed to build datapoint: {}", e))
    }
}
