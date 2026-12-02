# SentinelDesk

A small **SOC incident queue** built for a red team vs blue team competition, where I led the blue team. Analysts log, triage and track incidents in one place while the defended environment is monitored in Grafana.

## Highlights

- **Incident queue** – create, assign and track security incidents (FastAPI + PostgreSQL)
- **Private by design** – reachable only inside a Tailscale tailnet; Tailscale Serve is the single HTTPS entry point
- **Hardened containers** – non-root user, read-only root filesystem, no Linux capabilities, `no-new-privileges`, resource limits and health checks
- **Isolated database** – PostgreSQL has no published port and sits on an internal Docker network
- **Active defense** – IP, identity and MAC address blocking from the app and a host-level block script
- **Monitoring** – Grafana + Loki security dashboard fed by Grafana Alloy
- **Deterrents** – copy and screenshot protection on sensitive pages

## Tech

Python · FastAPI · PostgreSQL · Docker Compose · Tailscale · Grafana · Loki · Alloy · Bash

## Run locally

```bash
cd SentinelDesk-Tailscale-private_v03/SentinelDesk
cp .env.example .env        # set your own secrets
docker compose -f compose.yaml -f compose.dev.yaml up --build
```

Full deployment and security notes: [English](SentinelDesk-Tailscale-private_v03/SentinelDesk/README.md) · [Türkçe (v0.3)](SentinelDesk-Tailscale-private_v03/SentinelDesk/README-v03-TR.md)

> Built for an isolated competition lab. Secrets are never committed – use `.env.example` as a template.
