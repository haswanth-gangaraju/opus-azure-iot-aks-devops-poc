# Opus Azure IoT AKS DevOps POC

Greenfield Azure DevOps engineering POC demonstrating AKS cluster infrastructure, Azure App Gateway + Azure Front Door networking, and Windows 11 IoT Enterprise fleet management via Microsoft Intune — without requiring live Azure credentials.

## Architecture

```
AKS Cluster (Terraform)
    └── Azure App Gateway (WAF v2, routing rules, health probes)
    └── Azure Front Door (CDN, origin failover, WAF)

Intune MDM Fleet
    └── Update Rings (Pilot → Semi-Annual → Broad)
    └── Compliance Policies (BitLocker, Defender, Firewall)
    └── Fleet Monitor (stale devices, remediation, ring reporting)
```

## Modules

| Module | Purpose |
|---|---|
| `networking/app_gateway_config.py` | App Gateway WAF policy, backend pools, routing rules, health probes; Front Door origin groups, failover, weight-based routing |
| `intune/device_management.py` | Update ring config (deferral/deadline/active hours), compliance policy rules, device fleet enrollment + compliance assessment |
| `terraform/modules/aks/main.tf` | AKS cluster Terraform: node pools, network policy, Key Vault CSI, Log Analytics, autoscaling |

## Key Patterns

- **WAF Prevention Mode** — OWASP 3.2 ruleset with custom IP-block rules and priority deduplication
- **Path-based routing** — most-specific prefix matching for App Gateway backend resolution
- **Front Door failover** — primary/secondary origin selection by priority, weight-based load sharing
- **Update ring stages** — Pilot/Semi-Annual/Broad with configurable feature + quality deferral
- **Compliance enforcement** — per-rule remediation actions (block/warn/retire), fleet-wide compliance % reporting
- **Stale device detection** — last-sync threshold check for remote monitoring alerting

## Running Tests

```bash
pip install -r requirements.txt
pytest tests/ -v
```

## Tech Stack

- Python 3.11
- pytest (unit tests — no Azure credentials required)
- Azure App Gateway + Azure Front Door (modelled)
- Microsoft Intune / Windows 11 IoT Enterprise (modelled)
- Terraform AKS module (HCL)
