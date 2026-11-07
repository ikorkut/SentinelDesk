# SentinelDesk 1.1 — private Tailscale deployment

> **v0.3 additions** (security dashboard, IP/identity/MAC blocking, copy/screenshot deterrents, Grafana dashboard, local test setup): see [README-v03-TR.md](README-v03-TR.md).

A small SOC incident queue for a Blue Team / SOC lab.

## Target architecture

- Tailscale Serve is the only remote HTTPS entry point. It terminates TLS with the host's MagicDNS certificate and serves the app only within the tailnet.
- Docker publishes FastAPI on `127.0.0.1:8000` only. It is not bound to the LAN or public interfaces.
- PostgreSQL has no published host port and lives on an internal Docker network shared only with the app.
- Caddy is removed from this deployment: Serve already provides private HTTPS and reverse proxying.
- The app runs as UID/GID 10001, read-only root filesystem, no Linux capabilities, `no-new-privileges`, resource limits and health check.
- Tailscale Serve injects `Tailscale-User-Login` after stripping client-supplied identity headers. The app uses a validated login value only as a pseudonymous rate-limit/audit key; it is not a replacement for the SentinelDesk username/password login. The app port must remain loopback-only for this trust assumption.
- Passwords use Argon2id. No public registration; create the first admin with a one-off CLI.
- Opaque random server-side sessions; only SHA-256 token hashes are stored in DB.
- Session cookie uses `__Host-`, `Secure`, `HttpOnly`, `SameSite=Strict`, `Path=/`.
- CSRF tokens required for state-changing form submissions.
- Login failures are rate-limited by username + tailnet identity and by tailnet identity; no global account lock that trivially lets an attacker lock out a victim.
- Audit events store keyed hashes, not clear-text Tailscale login names.
- Security headers, request-body size limit, no server version header.

## Important security notes

This is a hardened training baseline, not a production-certified product. Before production use, add Alembic migrations, automated tests, dependency/image vulnerability scanning, signed image provenance, digest-pinned base images, backups/restore tests, retention policy, alerting and external log shipping.

**Tailnet membership is not automatically least-privilege.** Tailscale's default policy may allow all tailnet devices to reach one another. Review the tailnet policy and grant TCP 443 only to the intended group and the SentinelDesk server. Grants are additive: a broad existing rule can still allow access, so remove or narrow conflicting broad rules. Only a tailnet Owner/Admin/Network Admin can change the policy. Do not tag the server or edit policy until you have confirmed you retain management access.

Do not enable Tailscale Funnel. Use Serve only. Do not configure router port forwarding. Do not publish ports 8000 or 5432 on `0.0.0.0`.

## Prerequisites

- Debian server with permission to run Docker and Tailscale.
- Tailscale installed, server joined to the intended tailnet and online.
- MagicDNS and HTTPS certificates enabled for the tailnet (Serve will prompt if HTTPS needs enabling).
- Docker Engine 28.0.0 or later recommended for the loopback-published-port isolation behavior documented by Tailscale.
- A second device connected to the same tailnet for verification.

## Deploy on Debian

1. Copy this project directory to the server, for example to `/opt/sentineldesk`. Do not copy an existing `.env` from another machine. From the project directory:
   ```bash
   cp .env.example .env
   chmod 600 .env
   ```
2. Generate two independent secrets:
   ```bash
   openssl rand -hex 32
   openssl rand -hex 32
   ```
   Put the first in `POSTGRES_PASSWORD`, the second in `IP_PEPPER`. Never reuse them, commit `.env`, or paste its contents into chat.
3. Find the server's exact MagicDNS name:
   ```bash
   tailscale status --json | jq -r '.Self.DNSName' | sed 's/\.$//'
   ```
   If `jq` is unavailable, inspect `tailscale status` and the Tailscale admin console. Replace `siberlab.YOUR-TAILNET.ts.net` in `.env` with the exact DNS name returned. Keep the `localhost,127.0.0.1` entries. Do not use `*`.
4. Check Docker and Compose:
   ```bash
   docker version --format '{{.Server.Version}}'
   docker compose version
   ```
   If Docker is not installed or the server version is older than 28.0.0, stop and coordinate with the school administrator before installing/upgrading it.
5. Validate, build and start:
   ```bash
   docker compose config --quiet
   docker compose build --no-cache
   docker compose up -d
   docker compose ps
   curl -fsS http://127.0.0.1:8000/healthz
   ```
   The curl health check should print `ok`. `docker compose ps` should show `127.0.0.1:8000->8000/tcp` for the app and no published port for PostgreSQL.
6. Create the first administrator:
   ```bash
   docker compose exec app python -m app.bootstrap_admin
   ```
   Use a unique username and a long password (16+ characters). The password is not echoed.
7. Provision analyst/reporter accounts when needed:
   ```bash
   docker compose exec app python -m app.provision_user
   ```
   This command can create only `analyst` and `reporter` roles, not another admin.
8. Publish privately through Tailscale Serve:
   ```bash
   sudo tailscale serve --bg 8000
   sudo tailscale serve status
   ```
   The output should show an HTTPS URL like `https://siberlab.<tailnet>.ts.net/` proxying to `http://127.0.0.1:8000`. Use the exact URL printed by Serve. If prompted, enable HTTPS certificates for the tailnet. Do not use `tailscale funnel`.
9. From a second device on the same tailnet, open the exact HTTPS URL. Test again with Tailscale disabled on that client; the page must no longer load. Confirm that a non-authorized tailnet user/device is denied by the tailnet policy.

## Tailnet access policy

For a team deployment, create a group for the approved SentinelDesk users and a tag for the server, then grant that group TCP 443 access to that tagged server. Example shape (replace identities and merge carefully into the existing policy; do not overwrite the whole policy blindly):

```json
{
  "groups": {
    "group:sentineldesk-users": ["user1@example.com", "user2@example.com"]
  },
  "tagOwners": {
    "tag:sentineldesk": ["autogroup:admin"]
  },
  "grants": [
    {
      "src": ["group:sentineldesk-users"],
      "dst": ["tag:sentineldesk"],
      "ip": ["tcp:443"]
    }
  ]
}
```

This is a policy fragment, not a complete replacement policy. Remove/narrow any existing broad grants that also permit access; otherwise the new rule does not restrict access. After reviewing the policy and ensuring administrative access remains, an authorized admin can apply the tag to the server with `sudo tailscale up --advertise-tags=tag:sentineldesk`. Tagging changes the node identity; confirm SSH/admin grants first.

## Useful checks and operations

```bash
# Local app health (run on Debian)
curl -fsS http://127.0.0.1:8000/healthz

# Confirm the only host-published app address is loopback
docker compose ps
docker compose port app 8000
docker compose port db 5432

# Logs
docker compose logs --tail 100 app db

# Serve status
sudo tailscale serve status

# Stop private HTTPS sharing (does not stop containers)
sudo tailscale serve --https=443 off

# Stop the application stack
sudo docker compose down
```

The `docker compose port db 5432` command should show no host binding. Do not run `docker compose down -v` unless you intentionally want to delete the PostgreSQL data volume.

## Data handling and limitations

Incident descriptions are HTML-escaped on output. Do not store passwords, API keys, or sensitive personal data in incident descriptions; use synthetic lab data. Audit history is retained indefinitely in this baseline and needs a separately defined retention policy. The app uses `create_all` for initial lab setup; use formal migrations before production use.
