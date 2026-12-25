# API Reference

All endpoints return JSON (`application/json`).

When Basic Auth is enabled, include credentials in API requests.

## Endpoints

### `GET /api/advisories`

Active and resolved advisories with severity (`INFO`, `WARNING`, or `CRITICAL`), context, and action guidance.

This endpoint does not accept any query parameters.

**Example Response:**

```json
{
  "advisories": [
    {
      "severity": "WARNING",
      "timestamp": "2023-10-25T09:58:00Z",
      "title": "Port Scan Detected",
      "description": "Host 192.168.1.100 is scanning multiple ports on 10.0.0.5.",
      "action": "Investigate host 192.168.1.100 for compromise.",
      "resolved": false
    }
  ]
}
```

### `GET /api/dashboard`

Dashboard summary payload:

*Note: When aggregating Autonomous System (AS) statistics (`top_as`), FlowLens prioritizes the destination ASN (`dst_as`). If `dst_as` is 0, it falls back to the source ASN (`src_as`).*


- totals (`bytes`, `packets`, `flow_count`)
- live rates (`bps`, `pps`)
- active host/flow counts
- top source/destination lists
- protocol distribution

This endpoint does not accept any query parameters.

**Example Response:**

```json
{
  "total_bytes": 5000000,
  "total_packets": 15000,
  "bps": "10.50 Mbps",
  "pps": "3500.00 pps",
  "flow_count": 120,
  "active_flows": 45,
  "active_hosts": 10,
  "window": "10m0s",
  "top_src": [
    {
      "ip": "192.168.1.10",
      "bytes": 2500000,
      "packets": 7000,
      "pct": 50.0
    }
  ],
  "top_dst": [
    {
      "ip": "8.8.8.8",
      "bytes": 100000,
      "packets": 500,
      "pct": 2.0
    }
  ],
  "protocols": [
    {
      "name": "TCP",
      "bytes": 4500000,
      "packets": 14000,
      "pct": 90.0
    }
  ],
  "top_as": [
    {
      "asn": 15169,
      "name": "Google",
      "bytes": 2500000,
      "packets": 7000,
      "pct": 50.0
    }
  ]
}
```

### `GET /api/exporters`

Aggregated exporter-level traffic statistics.

This endpoint does not accept any query parameters.

**Example Response:**

```json
{
  "total_exporters": 1,
  "total_bytes": 1024000,
  "exporters": [
    {
      "ip": "10.0.0.1",
      "bytes": 1024000,
      "packets": 1500,
      "flow_count": 45,
      "pct": 100.0,
      "top_proto": "TCP",
      "first_seen": "2023-10-25T09:50:00Z",
      "last_seen": "2023-10-25T10:00:00Z"
    }
  ]
}
```

### `GET /api/flows`

Paginated flows from the in-memory ring buffer.

Query params:

| Param | Type | Description |
|---|---|---|
| `page` | int | Page number (default: `1`) |
| `src_ip` | string | Source filter: an IP, a prefix (`10.0.1`) or a CIDR (`10.0.0.0/8`) |
| `dst_ip` | string | Destination filter, same forms |
| `ip` | string | Source-or-destination filter, same forms |
| `port` | string | Source-or-destination port filter |
| `protocol` | string | Protocol name or number (for example `TCP`, `17`) |
| `app_proto` | string | Application protocol filter (e.g., `DNS`, `HTTPS`) |
| `app_cat` | string | Application category filter (e.g., `Network Services`) |
| `start` | string | Start timestamp (RFC3339, or `YYYY-MM-DDTHH:MM` in UTC) |
| `end` | string | End timestamp, same forms |
| `bytes_min` | int | Minimum bytes filter |
| `bytes_max` | int | Maximum bytes filter |
| `tcp_flags` | string | Flags that must all be set: names (`SYN,ACK`) or hex (`0x12`) |
| `tos` | int | Type of Service (ToS) / DSCP filter |
| `in_iface` | string | Input interface: index or a name from `collector.interface_names` |
| `out_iface` | string | Output interface, same forms |
| `src_as` | int | Source ASN filter |
| `dst_as` | int | Destination ASN filter |
| `src_mac` | string | Source MAC address filter |
| `dst_mac` | string | Destination MAC address filter |
| `vlan` | int | VLAN ID filter |
| `ether_type` | string | EtherType filter (e.g., `0x0800` or `2048`) |
| `exporter` | string | Exporter IP filter |
| `rtt_min` | int | Minimum RTT filter (microseconds) |
| `rtt_max` | int | Maximum RTT filter (microseconds) |
| `retrans_min` | int | Minimum retransmissions filter |
| `ooo_min` | int | Minimum out-of-order packets filter |
| `loss_min` | int | Minimum packet loss filter |
| `jitter_min` | int | Minimum jitter filter (microseconds) |
| `jitter_max` | int | Maximum jitter filter (microseconds) |
| `mos_min` | float | Minimum MOS (Mean Opinion Score) filter |

An invalid value (for example `bytes_min=lots`) returns `400 Bad Request` naming the parameter.

*Note: Extended `APIFlow` fields (e.g., NAT, IPv6, and TCP details) are omitted from JSON responses when empty. `icmp_type` and `icmp_code` are present for every ICMP and ICMPv6 flow, including the value `0`, and absent otherwise.*

**Example Response:**

```json
{
  "page": 1,
  "total_pages": 1,
  "total_flows": 12,
  "flows": [
    {
      "timestamp": "2023-10-25T10:00:00Z",
      "src_addr": "192.168.1.5",
      "dst_addr": "8.8.8.8",
      "src_port": 53535,
      "dst_port": 53,
      "protocol": "UDP",
      "bytes": 512,
      "packets": 4,
      "duration": "15ms",
      "app_proto": "DNS",
      "app_category": "Network Services"
    }
  ]
}
```

### `GET /api/hosts`

Aggregated host-level traffic statistics.

This endpoint does not accept any query parameters.

**Example Response:**

```json
{
  "total_hosts": 3,
  "total_bytes": 1024000,
  "hosts": [
    {
      "ip": "192.168.1.5",
      "bytes": 512000,
      "packets": 1500,
      "flow_count": 45,
      "first_seen": "2023-10-25T09:50:00Z",
      "last_seen": "2023-10-25T10:00:00Z",
      "pct": 50.0,
      "country": "Local"
    }
  ]
}
```

### `GET /api/macs`

Aggregated MAC-level traffic statistics.

This endpoint does not accept any query parameters.

**Example Response:**

```json
{
  "total_macs": 2,
  "total_bytes": 1024000,
  "macs": [
    {
      "mac": "aa:bb:cc:dd:ee:ff",
      "bytes": 512000,
      "packets": 750,
      "vlan": 100
    }
  ]
}
```

### `GET /api/sessions`

Bidirectional session aggregation with packet/byte stats and quality fields, sorted by bytes.

This endpoint does not accept any query parameters.

**Example Response:**

```json
{
  "total_sessions": 15,
  "total_bytes": 2048000,
  "total_packets": 3500,
  "sessions": [
    {
      "src_addr": "192.168.1.10",
      "dst_addr": "10.0.0.5",
      "src_port": 44444,
      "dst_port": 443,
      "protocol": "TCP",
      "bytes": 10240,
      "packets": 50,
      "flow_count": 2,
      "first_seen": "2023-10-25T09:55:00Z",
      "last_seen": "2023-10-25T10:00:00Z",
      "duration": "5m0s",
      "throughput": "34.13 bps",
      "app_proto": "HTTPS",
      "retrans": 1,
      "ooo": 0,
      "loss": 0,
      "tcp_flags": "FIN SYN PSH ACK"
    }
  ]
}
```

### `GET /api/vlans`

Aggregated VLAN-level traffic statistics.

This endpoint does not accept any query parameters.

**Example Response:**

```json
{
  "total_vlans": 2,
  "total_bytes": 1024000,
  "vlans": [
    {
      "id": 100,
      "bytes": 1024000,
      "packets": 1500,
      "flows": 45
    }
  ]
}
```

### `GET /capture/download`

Downloads a generated PCAP file.

Query params:

| Param | Type | Description |
|---|---|---|
| `file` | string | **Required**. The filename of the PCAP to download. |

Returns the requested PCAP file or an HTTP error if the file is not found.

### `POST /capture/start`

Starts a new packet capture session on the specified interface. This endpoint is meant to be called from the web UI and uses form submissions.

Form values:

| Param | Type | Description |
|---|---|---|
| `device` | string | **Required**. The network device to capture from. Must be listed in `capture.interfaces`. |
| `bpf` | string | Optional BPF filter. |
| `csrf_token` | string | **Required**. Anti-CSRF token. |

Returns a redirect to `/capture`, `403` if the device is not listed in `capture.interfaces`, `400` for an invalid device or filter, or another HTTP error.

### `POST /capture/stop`

Stops an active packet capture session. This endpoint is meant to be called from the web UI and uses form submissions.

Form values:

| Param | Type | Description |
|---|---|---|
| `id` | string | **Required**. The session ID to stop. |
| `csrf_token` | string | **Required**. Anti-CSRF token. |

Returns a redirect to `/capture`, or `404` if there is no such session.

### `GET /flows/export`

Exports filtered flows in CSV or JSON format.

Query params:

| Param | Type | Description |
|---|---|---|
| `format` | string | Output format: `csv` or `json` (default: `csv`). CSV output returns a standard comma-separated text file with headers. JSON output returns an array of objects. |

*Note: This endpoint also accepts all the flow filtering parameters available on `GET /api/flows` (e.g., `src_ip`, `dst_ip`, `protocol`, `bytes_min`, etc.).*

### `POST /flows/filter-preset/delete`

Deletes a saved filter preset. This endpoint is meant to be called from the web UI and uses form submissions.

Form values:

| Param | Type | Description |
|---|---|---|
| `name` | string | **Required**. The name of the preset to delete. |
| `csrf_token` | string | **Required**. Anti-CSRF token. |

Returns an HTTP 303 See Other redirect to `/flows?preset=<result>`, where the result is `deleted`, `notfound` or `failed`.

### `GET /flows/filter-preset/load`

Loads a saved filter preset and redirects to the flows explorer with the preset's filters applied.

Query params:

| Param | Type | Description |
|---|---|---|
| `name` | string | **Required**. The name of the preset to load. |

Returns an HTTP 303 See Other redirect to `/flows?{preset_filters}`. If the preset is not found or an error occurs, it redirects to `/flows?preset=notfound` or `/flows?preset=failed`.

### `POST /flows/filter-preset/save`

Saves a new filter preset. An existing preset is never overwritten; delete it first. This endpoint is meant to be called from the web UI and uses form submissions.

Form values:

| Param | Type | Description |
|---|---|---|
| `name` | string | **Required**. The name of the preset. |
| `description` | string | Optional description of the preset. |
| _filters_ | string | The filters to save, using the parameter names of `GET /api/flows`. At least one is required. |
| `csrf_token` | string | **Required**. Anti-CSRF token. |

*Note: Other parameters are ignored. Up to 100 presets can be stored; names and descriptions are limited to 200 characters.*

Returns a redirect to `/flows?preset=<result>`, where the result is `saved`, `name` (missing), `toolong`, `empty`, `duplicate`, `limit` or `failed`.

### `GET /healthz`

Liveness endpoint used by health checks and orchestration.

*Note: This endpoint does not require authentication even if Basic Auth is enabled.*

Example response:

```json
{
  "status": "ok",
  "uptime": "2h15m30s"
}
```

### `POST /pcap/import`

Uploads and imports a PCAP file for analysis. This endpoint is meant to be called from the web UI and accepts `multipart/form-data`.

Form values:

| Param | Type | Description |
|---|---|---|
| `pcap` | file | **Required**. The PCAP file to import (classic pcap, up to 200 MB). |
| `csrf_token` | string | **Required**. Anti-CSRF token. |

Returns a redirect to `/sessions?imported=<packets>`, `413` if the file is too large, or another HTTP error. The redirect also carries `shifted=1` if old timestamps were moved to the present, and `truncated=1` if the file was damaged or too long and only its first part was imported.

### `GET /ping`

Simple ping endpoint to check if the server is running. Returns `pong`.

*Note: This endpoint does not require authentication even if Basic Auth is enabled.*



### `GET /reports/export`

Exports a report in CSV or JSON format.

Query params:

| Param | Type | Description |
|---|---|---|
| `format` | string | Output format: `csv` or `json` (default: `csv`). CSV output returns a standard comma-separated text file with headers. JSON output returns an array of objects. |
| `start` | string | **Required**. Start timestamp (RFC3339, or `YYYY-MM-DDTHH:MM` in UTC) |
| `end` | string | **Required**. End timestamp, same forms |
| `group_by` | string | `app_proto` (default), `app_category`, `protocol`, `src_addr`, `dst_addr`, `dst_port`, `src_as` or `dst_as` |
| `metric` | string | Order rows by `bytes` (default), `packets` or `flows`. At most 100 rows are returned. |

## Webhooks

When `analysis.webhook_url` is configured, FlowLens sends new advisories, and advisories whose severity has risen, to the configured URL via HTTP POST. An advisory that stays active is not sent again. The payload is sent as `application/json`. The `severity` field uses exact uppercase strings: `"INFO"`, `"WARNING"`, or `"CRITICAL"`.

**Example Payload:**

```json
{
  "timestamp": "2023-10-25T10:00:00Z",
  "advisories": [
    {
      "severity": "WARNING",
      "title": "Port Scan Detected",
      "description": "Host 192.168.1.100 is scanning multiple ports on 10.0.0.5.",
      "action": "Investigate host 192.168.1.100 for compromise."
    }
  ]
}
```
