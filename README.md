# Watchtower — Cloud SOC Home Lab

A defensive monitoring lab built around a segmented AWS VPC: attacker and defender
infrastructure live in separate subnets, and a FastAPI + React SOC console gives you
one place to triage Windows Security events and Security Onion alerts.

Scope is **defensive**. Offensive tooling (Kali, Metasploit, atomic tests) is
deliberately not included or scripted here; no real hosts are scanned.

## 1. Try the console locally

```bash
python -m venv .venv
.venv/bin/pip install -r requirements.txt
cd web && npm install && npm run build && cd ..
.venv/bin/uvicorn app:app --port 8001             # http://localhost:8001
```

The first start seeds a synthetic dataset so the dashboard is populated. Imported
events are stored next to the demo ones in `watchtower.sqlite` (ignored by git) and
tagged separately.

### API

- `GET /api/alerts` — all alerts, newest first. Add `?demo=true` or `?demo=false`
  to isolate synthetic or imported records.
- `PATCH /api/alerts/{id}` — body `{"status": "New" | "In review" | "Resolved", "note": "..."}`.
  Returns 404 for unknown ids.
- `POST /api/import` — body `{"events": [ ... ]}` (1–2000 records). The whole batch is
  rejected with 422 and **nothing is written** if any record is unsupported or
  malformed. Re-importing the same payload skips duplicates.

Supported event shapes:

| Source | Fields used |
| --- | --- |
| Windows Security (Elastic/ECS or raw) | `winlog.event_id` / `Id`, `host.name` / `MachineName` / `winlog.computer_name`, `@timestamp` / `timestamp` / `TimeCreated` |
| Security Onion / Suricata | `alert.signature` / `suricata.eve.alert.signature` / `rule.name`, `alert.severity`, `alert.signature_id`, `dest_ip` |

Also accepts an Elasticsearch search response item (`_source` wrapper). Times must
include a timezone. Unsupported Windows event IDs are rejected rather than guessed.

Windows events mapped: 4624, 4625, 4719, 4720, 4728, 4732, 4740, 1102. Mapped IDs carry
a candidate MITRE ATT&CK technique as a **starting point for review**, not a verdict.

The UI's **Import** dialog accepts pasted JSON (an array or a single object) and has a
working sample payload.

## 2. Deploy the AWS base

`infra/main.tf` (Terraform ≥ 1.6, AWS provider ~> 6.0) builds:

- VPC `10.42.0.0/16`, DNS hostnames on, tagged `Project = Watchtower-Lab`.
- Two public subnets with **auto-assign public IP disabled**: `monitoring` (`10.42.10.0/24`)
  and `endpoints` (`10.42.20.0/24`).
- One security group per subnet. The only ingress rule anywhere allows TCP/5044 (Beats)
  from the `endpoints` SG into the `monitoring` SG; egress from endpoints is limited to
  the same SG. **There are no 0.0.0.0/0 rules** — add your own admin path deliberately.
- VPC Flow Logs (all traffic, 7-day retention) to `/watchtower/vpc-flows` via a
  least-privilege IAM role scoped to that log group.

```bash
cd infra
terraform init
terraform validate
terraform plan -out=tfplan      # review before applying; note any costs (Flow Logs, EC2)
terraform apply tfplan
terraform output zones          # subnet + SG IDs to attach instances
terraform destroy               # tear down when finished
```

The nodes themselves (Security Onion / Windows AD images) are intentionally not baked
in: image IDs, licensing and sizing depend on your account and region. Launch them in
the two subnets without public IPs, attach the matching security group, and forward
Windows events to Security Onion over 5044. Only `terraform init`, `fmt` and `validate`
were run for this repo; no AWS resources were created.

### Suggested lab layout

```
Internet (your admin only, via SSM or a bastion you add)
        │
        ▼
monitoring subnet  ── Security Onion (log collector, IDS)
        ▲  5044/tcp
        │  only SG-to-SG, no public IPs
endpoints subnet   ── Windows DC / workstations (Event Log forwarding)
```

## 3. Layout

```
app.py              FastAPI app: SQLite store, triage PATCH, validated import
events.py           Normalizer, Windows event catalogue, synthetic seed generator
test_app.py         pytest suite (seeding, triage, imports, duplicates, atomic reject)
infra/main.tf       VPC, subnets, SG rules, Flow Logs, IAM
web/                React + Vite dashboard (severity mix, ATT&CK coverage, queue, triage drawer)
```

Tests: `.venv/bin/python -m pytest -q`. Terraform checks: `terraform -chdir=infra fmt -check -recursive && terraform -chdir=infra validate`.
