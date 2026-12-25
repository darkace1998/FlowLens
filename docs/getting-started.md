# Getting Started

## Prerequisites

- Go 1.25+
- Optional: Docker / Docker Compose
- Optional: Helm (for Kubernetes)

## Run from Source

```bash
git clone https://github.com/darkace1998/FlowLens.git
cd FlowLens
go build -o flowlens ./cmd/flowlens/
./flowlens
```

Run with a custom config file:

```bash
./flowlens configs/flowlens.yaml
```

## Run with Docker

```bash
docker build -t flowlens .
docker run -d \
  -p 2055:2055/udp \
  -p 4739:4739/udp \
  -p 6343:6343/udp \
  -p 8080:8080 \
  --name flowlens \
  flowlens
```

Run with custom config mount:

```bash
docker run -d \
  -p 2055:2055/udp \
  -p 4739:4739/udp \
  -p 6343:6343/udp \
  -p 8080:8080 \
  -v /path/to/flowlens.yaml:/app/configs/flowlens.yaml \
  --name flowlens \
  flowlens
```

## Enabling Full GeoIP

FlowLens includes a built-in table of well-known IPs. For full geolocation, download a CSV database (like IP2Location LITE) and mount it.

```bash
docker run -d \
  -p 2055:2055/udp \
  -p 4739:4739/udp \
  -p 6343:6343/udp \
  -p 8080:8080 \
  -v /path/to/flowlens.yaml:/app/configs/flowlens.yaml \
  -v /path/to/db.csv:/app/db.csv \
  --name flowlens \
  flowlens
```
Make sure `storage.geoip_path` in `flowlens.yaml` points to `/app/db.csv`.

## Run with Docker Compose

```bash
docker compose up -d
```

To use a custom configuration file, uncomment the relevant volume line in `docker-compose.yml` before starting.

## Run with Helm

```bash
helm install flowlens deploy/helm/flowlens/
```

Set FlowLens options under `config`, using the keys from the [configuration reference](configuration.md):

```yaml
# my-values.yaml
service:
  type: LoadBalancer   # so network devices can reach the UDP ports
config:
  web:
    username: admin
    password: change-me
```

```bash
helm install flowlens deploy/helm/flowlens/ -f my-values.yaml
```

See all chart options in `deploy/helm/flowlens/values.yaml`.

## Resource Sizing Guidance

| Environment | CPUs | Memory | Notes |
|---|---:|---:|---|
| Low traffic (<1K flows/s) | 0.5 | 128 MB | Home lab / small office |
| Medium traffic (1K–10K flows/s) | 1 | 256 MB | Branch deployment |
| High traffic (10K–50K flows/s) | 2 | 512 MB | Data center/core |
| Very high traffic (>50K flows/s) | 4 | 1 GB | Dedicated host recommended |

Primary disk consumers are the SQLite database and capture files. Use persistent volumes for `/app/data` and `/app/captures`.
