mod config;
mod error;
mod influxdb;
mod output;

use config::ConfigFile;
use influxdb::{InfluxDbConfig, InfluxDbWriter};
use output::HopContext;
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::Arc;
use std::thread;

fn main() -> anyhow::Result<()> {
    // Load configuration
    let config = ConfigFile::load("config/trippd.toml")?;
    let privilege_mode = config.privilege_mode();

    // Load InfluxDB config from fixed path
    let influxdb_config = InfluxDbConfig::load("config/influxdb.toml")?;

    // Check for debug mode via environment variable
    let debug_mode = std::env::var("DEBUG")
        .map(|v| v == "1" || v.to_lowercase() == "true")
        .unwrap_or(false);

    println!("Running in {:?} mode", privilege_mode);

    // Create tokio runtime for async InfluxDB operations
    let runtime = Arc::new(
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()?,
    );

    // Create InfluxDB writer (required - will fail if cannot connect)
    let influxdb_writer =
        Arc::new(runtime.block_on(InfluxDbWriter::new(&influxdb_config, Arc::clone(&runtime)))?);

    println!(
        "Writing to InfluxDB: {}/{}/{}",
        influxdb_config.url, influxdb_config.org, influxdb_config.bucket
    );

    // Resolve targets with merged defaults
    let targets = config.resolve_targets();

    if targets.is_empty() {
        anyhow::bail!("No targets configured");
    }

    // Spawn a thread for each target
    let handles: Vec<_> = targets
        .into_iter()
        .map(|target| {
            let writer = influxdb_writer.clone();
            thread::spawn(move || {
                println!("Tracing target: {}", target.host);

                // For now, parse the host as an IP directly
                // TODO: Add DNS resolution
                let addr = match IpAddr::from_str(&target.host) {
                    Ok(addr) => addr,
                    Err(e) => {
                        eprintln!("Failed to parse address {}: {}", target.host, e);
                        return;
                    }
                };

                match target.build_tracer(addr, privilege_mode) {
                    Ok(tracer) => {
                        let tracer = Arc::new(tracer);
                        let tracer_clone = Arc::clone(&tracer);
                        let target_clone = target.clone();

                        if let Err(e) = tracer.run_with(move |round| {
                            if let Some(ctx) = HopContext::new(&target_clone, addr, &tracer_clone) {
                                for entry in ctx.entries_from_round(round) {
                                    // Debug output if enabled
                                    if debug_mode {
                                        if let Ok(json) = entry.to_json() {
                                            println!("{}", json);
                                        }
                                    }

                                    // Write to InfluxDB
                                    if let Err(e) = writer.write(entry) {
                                        eprintln!("Failed to write to InfluxDB: {}", e);
                                    }
                                }
                            }
                        }) {
                            eprintln!("[{}] Tracer error: {}", target.host, e);
                        }
                    }
                    Err(e) => {
                        eprintln!("Failed to create tracer for {}: {}", target.host, e);
                        eprintln!(
                            "Hint: Try running with sudo, or set unprivileged = true in config"
                        );
                    }
                }
            })
        })
        .collect();

    // Wait for all threads (they run forever, so Ctrl+C to stop)
    for handle in handles {
        let _ = handle.join();
    }

    Ok(())
}
