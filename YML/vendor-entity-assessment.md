# Vendor Entity Assessment (Simplified) — Specification

## 1. Purpose & Entity vs. Solution Split

The [`YML/vendor-entity-assessment.yaml`](vendor-entity-assessment.yaml) framework is a streamlined, **organization-level** Third-Party Risk Management (TPRM) framework built for CISO Assistant's **Entity** object.

It is specifically de-duplicated to pair with the **Application Security Assessment Framework** ([`YML/appsec.yml`](appsec.yml)), which assesses each product, platform, or SaaS service (**Solution** object):

| CISO Assistant Object | Framework | Scope |
| :--- | :--- | :--- |
| **Entity** (Vendor Organization) | `vendor-entity-assessment` (**19 reqs**) | Corporate governance, ISO 27001 / SOC 2 tracking, CISO leadership, workforce offboarding & screening, cyber insurance & financial viability, corporate privacy/DPO, sanctions/jurisdiction/NIS2/DORA, corporate workforce IAM/endpoints/SOC/PSIRT, corporate IRP & 24/7 contacts, RCA & crisis cooperation, corporate BCP/DRP, contractual reversibility/insolvency/escrow, sub-processor register, and corporate fourth-party TPRM. |
| **Solution** (Product / SaaS / App) | `appsec` ([`YML/appsec.yml`](appsec.yml)) | Application profiling, SSO/SAML/OIDC & SCIM/IGA, RBAC, OWASP Top 10, encryption at rest/transit, secrets management, secure SDLC (SAST/DAST/SCA/SBOM), WAF/DDoS/API rate limiting, non-prod data sanitization, SIEM telemetry export, pentesting, solution backups/OS patching, and SaaS contractual controls (MSA, GDPR Art. 28 DPA, EU residency, 30-day sub-processor notice, 24–48h GDPR breach SLA, DSR & data deletion, audit rights, PCI DSS, AI training prohibition). |

---

## 2. Domains & Requirement Summary

| Domain | Focus Area | Total Reqs | Baseline (`info`) | Conditional Track |
| :--- | :--- | :---: | :---: | :--- |
| **`PROF`** | Entity Profiling & Criticality | 3 | 3 | Triggers `critical_entity` and `subprocessors_used` |
| **`GOV`** | Corporate Governance, Assurance & Certifications | 5 | 3 | `GOV.04` (screening), `GOV.05` (cyber insurance) → `critical_entity` |
| **`LEGAL`** | Legal, Privacy & Regulatory Compliance | 2 | 2 | — |
| **`SEC`** | Corporate Security Baseline (Entity Hygiene) | 3 | 2 | `SEC.03` (corporate SOC / PSIRT) → `critical_entity` |
| **`INC`** | Incident Response, Resilience & Exit Readiness | 4 | 2 | `INC.03` (corporate BCP/DRP), `INC.04` (reversibility/escrow) → `critical_entity` |
| **`SCM`** | Fourth-Party & Sub-processor Governance | 2 | 0 | `SCM.01`–`SCM.02` → `subprocessors_used` |
| **Total** | **6 Domains** | **19** | **12** | **+5 (`critical_entity`), +2 (`subprocessors_used`)** |

---

## 3. De-duplication & Boundary Matrix (`vendor-entity-assessment` vs. `appsec`)

### A. Controls Intentionally Omitted (Already Covered in `appsec.yml`)
The following controls were **excluded** from `vendor-entity-assessment` because `appsec.yml` already evaluates them on the **Solution**:
- **Contractual Audit Rights** → `appsec:saas_audit_and_compliance:q1`
- **30-Day Prior Notice & Objection Right for Sub-processors** → `appsec:saas_data_hosting_and_residency:q3`
- **GDPR Art. 28 DPA Execution & EU/EEA Data Residency** → `appsec:saas_data_hosting_and_residency:q1`, `q2`
- **24–48h SaaS GDPR Breach Notification Clause** → `appsec:saas_data_hosting_and_residency:q4`
- **DSR Assistance & Post-Termination Data Deletion/Return** → `appsec:saas_data_hosting_and_residency:q5`, `appsec:data_destruction`
- **Personnel NDAs & Annual Security Awareness Clauses (SaaS)** → `appsec:saas_confidentiality_and_data_protection:q1`, `appsec:saas_security_awareness`
- **AI Model Training Prohibition** → `appsec:saas_subcontractor_management:q2`
- **All Solution Technical Controls** (SSO/SCIM, MFA on app/tenant console, RBAC, OWASP Top 10, encryption, secrets, SDLC/SAST/DAST/SBOM, WAF/DDoS, SIEM log export, pentesting, solution backups/RTO/RPO, PCI DSS).

### B. Complementary Controls (Distinct Scope — No Redundancy)
Every requirement in `vendor-entity-assessment` that touches a topic adjacent to `appsec.yml` has a clearly distinct **Entity-level** scope (also documented in each node's `annotation` field):

| VEA Req | Closest `appsec.yml` Node | Why It Is Not a Duplicate |
| :--- | :--- | :--- |
| **`PROF.02`** (Entity Aggregate Data Sensitivity) | `data_classification` | Captures **aggregate Entity-wide** max sensitivity across all solutions/engagements (not a single app). |
| **`PROF.03`** (Entity Strategic Dependency) | `hosting` (availability) | Captures **vendor replaceability & insolvency concentration risk** (not single-app uptime). |
| **`GOV.01`** (ISO 27001 / SOC 2 Type II) | `saas_contract_compliance:q2` | `appsec` only uses it as a binary SaaS branching gate (`saas_uncertified`). `VEA` verifies scope/validity/bridge letters and tracks **annual renewal** for *all* vendor types (COTS, consulting, hosting, SaaS). |
| **`GOV.02`** (CISO Leadership & Risk Program) | `saas_governance_and_policy` | `appsec` only checks *contractual* ISMS clauses for *uncertified SaaS*. `VEA` verifies **named cybersecurity leadership (CISO)** and actual corporate governance across *all* vendor entities. |
| **`LEGAL.01`** (Corporate Privacy & DPO) | `saas_data_hosting_and_residency:q2` | `appsec` checks the solution's GDPR Art. 28 DPA. `VEA` verifies the vendor's **corporate privacy organization, DPO, and RoPA**. |
| **`LEGAL.02`** (Jurisdiction, Sanctions, SCCs, NIS2/DORA) | `saas_data_hosting_and_residency:q1` | `appsec` checks EU/EEA hosting for the solution. `VEA` verifies **corporate sanctions/jurisdiction clearance, SCCs/TIAs, and NIS2/DORA alignment**. |
| **`SEC.01`** (Corporate Workforce IAM/MFA) | `saas_iam` / `saas_entitlements_and_privileges` | `appsec` checks SaaS tenant-admin MFA and (only for uncertified SaaS) contractual tenant RBAC. `VEA` verifies **actual internal corporate workforce MFA & IAM** across all vendor types. |
| **`SEC.02`** (Corporate Endpoints & Patching) | `saas_workstation_security` / `saas_mobile_security` | `appsec` only checks *contractual* endpoint clauses for *uncertified SaaS*. `VEA` verifies **actual corporate fleet MDM/EDR/encryption/patching** for all vendor entities. |
| **`INC.02`** (RCA & Crisis Cooperation) | `saas_data_hosting_and_residency:q4` | `appsec` checks the SaaS GDPR 24–48h breach notice clause. `VEA` verifies **Root Cause Analysis (RCA), forensic cooperation, and cross-engagement/corporate breach notification**. |
| **`INC.03`** (Corporate BCP/DRP) | `backup_and_disaster_recovery` / `saas_backup_and_business_continuity` | `appsec` covers solution backups/DR (self-hosted or uncertified SaaS). `VEA` covers **corporate operational continuity** (staff, support, facilities) for all critical entities. |
| **`INC.04`** (Reversibility & Insolvency/Escrow) | `saas_data_hosting_and_residency:q5` | `appsec` covers solution data deletion/return. `VEA` covers **transition assistance, reversibility timelines, and insolvency/escrow safeguards**. |
| **`SCM.02`** (Corporate Fourth-Party TPRM) | `saas_subcontractor_management:q1` | `appsec` only checks subcontractor flow-down for *uncertified SaaS*. `VEA` verifies the vendor's **corporate TPRM program** across all vendor types (including certified SaaS & non-SaaS). |

### C. Strictly Unique to `vendor-entity-assessment` (Not in `appsec.yml`)
- **`PROF.01`** — Entity relationship scope & sub-processor reliance
- **`GOV.03`** — Workforce offboarding & 24h access revocation SLA
- **`GOV.04`** — Pre-employment background screening
- **`GOV.05`** — Cyber liability insurance & financial viability
- **`SEC.03`** — Corporate SOC/SIEM monitoring & PSIRT / `security.txt` vulnerability disclosure
- **`INC.01`** — Corporate Incident Response Plan (IRP), tabletop testing & 24/7 escalation contacts
- **`SCM.01`** — Authorized sub-processor register & geographic/concentration visibility

---

## 4. Dynamic Implementation Groups

```mermaid
flowchart TD
    START["Entity Assessment Initiated"] --> P1["PROF.01: Relationship & Sub-processors"]
    START --> P2["PROF.02: Aggregate Data Confidentiality Tier"]
    START --> P3["PROF.03: Strategic Dependency Tier"]

    P1 -->|Uses sub-processors| G_SCM["subprocessors_used\n(SCM.01 - SCM.02)"]
    P2 -->|Tier 1 or Tier 2| G_CRIT["critical_entity\n(GOV.04-05, SEC.03, INC.03-04)"]
    P3 -->|Tier 1 or Tier 2| G_CRIT
    P2 -->|Tier 3 or Tier 4| G_BASE["Core Entity Baseline (info)\n(12 requirements)"]
```

---

## 5. Automated Quantitative Risk Scenarios (6 Scenarios)

Responses to `vendor-entity-assessment` automatically drive 6 Entity-level risk scenarios across the $4 \times 4$ risk matrix:

| Ref ID | Risk Scenario Name | Likelihood Driver | Impact Driver |
| :--- | :--- | :--- | :--- |
| `entity_governance_and_assurance_failure` | Vendor entity governance and assurance failure | `GOV.01` | `PROF.02` (Aggregate Confidentiality) |
| `vendor_corporate_compromise` | Compromise of vendor corporate environment and workforce accounts | `SEC.01` | `PROF.02` (Aggregate Confidentiality) |
| `entity_legal_and_privacy_non_compliance` | Legal, privacy, or regulatory non-compliance by vendor entity | `LEGAL.01` | `PROF.02` (Aggregate Confidentiality) |
| `delayed_vendor_breach_notification` | Inadequate vendor incident response and RCA cooperation | `INC.02` | `PROF.02` (Aggregate Confidentiality) |
| `entity_disruption_or_exit_failure` | Vendor corporate disruption, insolvency, or disorderly exit | `INC.03` | `PROF.03` (Strategic Dependency / Availability) |
| `fourth_party_subprocessor_breach` | Fourth-party sub-processor security breach | `SCM.02` | `PROF.02` (Aggregate Confidentiality) |

---

## 6. Loading into CISO Assistant

```bash
python3 main.py --load-framework YML/vendor-entity-assessment.yaml --backup-before-load snapshot
```
