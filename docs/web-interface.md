# Web Interface

After startup, open `http://localhost:8080`.

## Pages

| Page | Path | Description |
|---|---|---|
| Dashboard | `/` | Throughput, top talkers, protocol and application breakdown, TCP health, traffic by interface |
| Flow Explorer | `/flows` | Search/filter flows, paginate, export, and manage filter presets |
| Hosts | `/hosts` | Host inventory with traffic and GeoIP context |
| Sessions | `/sessions` | Bidirectional session views, quality metrics, and PCAP file import |
| Advisories | `/advisories` | Active and resolved advisories |
| Reports | `/reports` | Historical reporting from SQLite data |
| Map | `/map` | Geographic host map. The background is loaded from OpenStreetMap by your browser; markers and table work offline |
| Capture | `/capture` | Start/stop capture and download PCAP files |
| VLANs | `/vlans` | VLAN traffic breakdown |
| MACs | `/macs` | MAC-level traffic statistics |
| Counters | `/counters` | sFlow counter summaries |
| Exporters | `/exporters` | Per-exporter comparisons and activity |
| About | `/about` | Runtime status and configuration summary |
| Healthz | `/healthz` | Liveness endpoint returning JSON status |
| Ping | `/ping` | Simple text endpoint returning "pong" |

## Notes

- All times are shown and entered in UTC.
- Click a column heading to sort by it, or focus it and press Enter. Flow Explorer sorts the rows of the current page.
- Filter presets are shared by all users and stored in `data/filter_presets.json`, relative to the working directory.
