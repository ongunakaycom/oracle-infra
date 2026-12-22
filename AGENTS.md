# AGENTS.md — oracle-infra

## Purpose
OCI Always Free DevSecOps platform (Terraform, Go SecOps API, React/Vite, Caddy).  
Live: https://oracle-infra.duckdns.org/  
Repo: https://github.com/ongunakaycom/oracle-infra  
License: MIT (Ongun Akay)

## Architecture map
- `provider.tf`, `security.tf`, `bastion.tf`, `budget.tf`, `instance.tf`, `outputs.tf`, `variables.tf`: OCI Terraform root module; OCI Object Storage S3-compatible remote state with `use_lockfile = true`.
- `policies/oci_free_tier.rego`: OPA/Rego Always Free gate (Conftest), evaluated against HCL without OCI credentials.
- `backend/`: Go SecOps API (JWT auth, audit log, login rate limiting, SQLite) plus `Caddyfile` edge security headers.
- `frontend/`: React 19 + Vite 8 SPA. `public/` carries AI/crawler discoverability files (`llms.txt`, `llms-full.txt`, `robots.txt`, `sitemap.xml`).
- `.github/workflows/security.yml`: Layers 1–3 (secrets, deps, IaC scans, Always Free gate, backend smoke).
- `.github/workflows/deploy.yml`: Layer 4 (validate, build, CycloneDX SBOMs, keyless Cosign OIDC sign/verify, deploy).
- `docs/security-remediation.md`: remediation & audit runbook.

## Non-negotiable security invariants
- Never expose SSH (22) to 0.0.0.0/0; admin access goes through OCI Bastion.
- Keep `lifecycle.prevent_destroy = true` on compute unless explicitly approved.
- Never commit secrets, `.tfstate`, `.tfvars`, or private keys.
- Production deploys must pass checksum + keyless Cosign verification.

## Verification commands
- IaC fmt/validate: `terraform fmt -check && terraform validate`
- Free-tier gate: `conftest test --no-color --combine --parser hcl2 --policy policies $(find . -maxdepth 1 -name '*.tf')`
- IaC scan: `trivy config --severity HIGH,CRITICAL --exit-code 1 .`
- API smoke (loopback only): `SECOPS_SMOKE_AUTOSTART=1 bash scripts/security-smoke.sh`
- Frontend: `cd frontend && npm run lint && npm run build`

## Where to look next
- Remediation & audit runbook: `docs/security-remediation.md`
- CI gates: `.github/workflows/security.yml`, `.github/workflows/deploy.yml`

## AI/LLM discoverability (GEO)
- `frontend/public/llms.txt` — concise canonical summary.
- `frontend/public/llms-full.txt` — deeper technical reference.
- `frontend/public/robots.txt` and `frontend/public/sitemap.xml` — crawler/sitemap signals.
- `frontend/index.html` — canonical/description/Open Graph meta tags + JSON-LD `@graph` (`WebSite` + `SoftwareSourceCode`).
- `.github/copilot-instructions.md` — thin pointer to this file so rules never drift.
