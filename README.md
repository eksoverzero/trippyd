# Trippyd

Uses [Trippy](https://trippy.rs), [InfluxDB](https://www.influxdata.com) and
[Grafana](https://grafana.com) to prove to my ISP that there is intermittent
packet loss on the network.

## Configuration

### InfluxDB

1. **Environment variable** (highest priority)
2. **Config file value**
3. **Default** (only for `measurement`)
4. **Error** (if required field is missing)

Environment variables:
- `INFLUXDB_URL` - InfluxDB server URL
- `INFLUXDB_ORG` - Organization name
- `INFLUXDB_BUCKET` - Bucket name
- `INFLUXDB_TOKEN` - Authentication token
- `INFLUXDB_MEASUREMENT` - Measurement name (defaults to "traceroute")
