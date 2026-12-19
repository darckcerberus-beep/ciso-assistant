# Application Security Policy & Contextual Requirements Applicability Matrix

> **Framework Source**: [`YML/appsec.yml`](../YML/appsec.yml) (**v80** — Self-Contained Application Security Assessment Framework: 65 requirement nodes, 52 assessable nodes, 12 Implementation Groups, 47 risk scenarios, 34 reference controls).

---

## 1. Executive Summary & Policy Scope

This document establishes the **Application Security Policy (AppSec)** and the **Contextual Applicability Matrix** governing all software applications across the organization.

The objective is to enforce defense-in-depth while eliminating irrelevant security requirements based on five primary context dimensions:
1. **Lifecycle Stage**: New / Greenfield application (`To be built`, Design-Phase Security by Design) vs. Existing Production application (`Existing app`).
2. **Software Delivery & Hosting Model**: Custom software (In-house) vs. Bought software (COTS deployed internally) vs. SaaS (Third-party hosted).
3. **Data Classification, GDPR & Availability Profiling**: Multi-dimensional business sensitivity + disclosure harm + GDPR personal data category & subject volume (drives Confidentiality Impact `1–4`), paired with **Availability & Business Criticality (`availability_classification`)** RTO/MTD tiers (drives Availability Impact `1–4` for DDoS, backup/DR, OS patching, software obsolescence, and SaaS continuity scenarios; neither hides security controls).
4. **Intended Users & Network Exposure (Multi-Select 3-Way)**: Internal/M2M only, Public / External users Internet-Facing (Cloudflare WAF), and/or Internal (incl. WFH) & Outsourced Contractors Internet-Exposed (Azure App Proxy or corporate VPN / VDI) for self-hosted apps (`multiple_choice`, allowing dual-audience apps to trigger both edge tracks).
5. **Authentication Architecture**: Exclusive Enterprise SSO vs. Hybrid (SSO + local break-glass/external accounts) vs. Direct Local Authentication vs. Machine-to-Machine (mTLS / OAuth2 Client Credentials).

---

## 2. Software Delivery & Hosting Responsibility Model

| Delivery Model | Software Development Tier | Infrastructure Hosting Tier | Active Tracks |
| :--- | :--- | :--- | :--- |
| **Custom Software** (In-House) | Internal Engineering Teams (Full Code & CI/CD Scope) | Internal Infrastructure (Full Hosting Scope) | `info`, `existing_app`, `baseline`, `custom_app`, `infra` (+ `internet_facing` if public, or `internal_internet_exposed` if WFH/contractor internet-exposed) |
| **Bought Software (COTS)** | Third-Party Vendor (No internal source code access) | Internal Infrastructure (Full Hosting Scope) | `info`, `existing_app`, `baseline`, `cots_app`, `infra` (+ `internet_facing` if public, or `internal_internet_exposed` if WFH/contractor internet-exposed) |
| **SaaS Platform** (Vendor Operated) | Third-Party Vendor (Contractual & SOC 2 / ISO 27001 Scope) | Third-Party Cloud (Contractual & SOC 2 / ISO 27001 Scope) | `info`, `existing_app`, `baseline`, `saas_app` (+ `saas_uncertified` if uncertified) |

### Design-Phase (`To be built`) vs. Existing Production (`Existing app`) Policy
- **Existing Apps (`application_description:q3 == Existing app` → `existing_app` IG)**: Displays `hosting` (`q1`–`q2`, `q4`–`q9`, `q8b`, `_delegate`) and `baseline_splash`, activating operational tracks evaluated for live control implementation (`Yes` / `No`). Gaps `< 100%` generate Applied Controls (`to_do`), Audit Findings, and Risk Scenarios, and the primary Asset `lifecycle_stage` is materialized as **`active`**.
- **New / Greenfield Apps (`application_description:q3 == To be built` → `new_app` IG)**:
  - Displays only streamlined **`design_hosting`** (`q1` planned delivery model, `q2` planned intended users & 3-way network exposure, `q3` planned SaaS vendor certification) and concludes on `thank_you_splash`.
  - **Operational "what is in place" questions and track-delegation ("who can answer") questions are completely skipped** and excluded from `pending_dependencies`.
  - Applicable security controls are provisioned upfront in `to_do` status and **pre-prioritized (`P1`–`P4`)** from Data Classification impact (`--design-controls` / Menu Option 16 / `/api/design-controls`), transitioning Asset `lifecycle_stage` from **`planned`** to **`implementing`**.
  - Any control marked **`deprecated`** (*"will not be done"*) is excluded from planned mitigations and raises its linked Risk Scenario at **Level 4** (full decline) or proportional **Level 3 / Level 2** (partial decline) via `--evaluate-design` / `/api/evaluate-design`.
  - Before launch, `--check-go-live` verifies completion, overdue ETAs, justifications, and risk acceptance; `--promote-to-production` transitions the app to `Existing app` (`active`) with zero data loss. See [Design-Phase Controls Guide](design_phase_controls_guide.md).

---

## 3. Dynamic Selection Mechanisms in CISO Assistant

### A. Implementation Groups (11 IGs) — Node-Level Scoping
- `info` (`default_selected: true`): Core application profiling (`application_description`, `stakeholder_identification`, `data_classification`, `availability_classification`; 4 assessable nodes).
- `new_app`: Streamlined delivery, 3-way exposure, and SaaS certification profiling for `To be built` applications (`design_hosting`; 1 assessable node; skips operational and track-delegation questions).
- `existing_app`: Delivery, 3-way exposure, and multi-respondent track assignment profiling for `Existing app` assessments (`hosting` + `baseline_splash`; 1 assessable node).
- `baseline`: Core authentication & access control applicable to existing applications (2 assessable nodes).
- `custom_app`: Custom in-house software controls (10 assessable nodes: 6 exclusive + 4 shared with `cots_app`).
- `cots_app`: Bought/COTS software deployment & vendor maintenance controls (6 assessable nodes: 2 exclusive + 4 shared with `custom_app`).
- `infra`: Self-hosted infrastructure & hosting security controls (7 assessable nodes: secrets, encryption in transit/at rest, logging, SIEM, backup/DR, OS patching; excluded for SaaS).
- `internet_facing`: Public edge **Cloudflare WAF** / reverse proxy / rate limiting and external penetration testing for self-hosted public Internet-facing apps (2 assessable nodes).
- `internal_internet_exposed`: Secure remote access for self-hosted apps accessed over the Internet by internal (incl. WFH) users and/or outsourced contractors via **Azure App Proxy** (Entra ID pre-authentication + MFA/Conditional Access) or corporate **VPN / VDI** (1 assessable node: `internal_remote_access_proxy_vpn`).
- `saas_app`: Core SaaS contractual, GDPR Art. 28 residency, admin MFA, audit rights, PCI DSS, and non-conformity controls (7 assessable nodes).
- `saas_uncertified`: Detailed vendor security exhibit controls triggered when the SaaS vendor is not ISO/IEC 27001 or SOC 2 Type II certified (14 assessable nodes, including AI training prohibition in `saas_subcontractor_management:q2`).

### B. Multi-Dimensional Data Classification & GDPR Impact
Data classification (`data_classification:q1`–`q4`) strictly determines the **confidentiality impact level (1–4)** for risk scenario calculations using a deterministic 2D matrix ($D \times I$) harmonized with GDPR personal data category (`q3`) and data-subject volume multiplier (`q4`, $1.0\times$ or $1.5\times$):
$$\text{Final Impact} = \max(\text{Matrix}[D][I],\; I_{\text{gdpr}}) + 1 \in \{1..4\}$$
It intentionally does **not** activate or hide implementation groups. See [Data Classification Policy Guide](data_classification_policy_guide.md).

### C. Intra-Node Dependencies (`depends_on`) — Question-Level Scoping
16 requirement nodes use intra-node `depends_on` rules to suppress irrelevant follow-up questions (e.g., `design_hosting:q2`/`q3`, hiding password/MFA questions for exclusive SSO or M2M APIs, hiding DR drill testing when no automated backups exist, hiding vendor patch SLAs for End-of-Life COTS software, and revealing `_delegate` contact text fields including `q8b_delegate` when a track is delegated).

---

## 4. Policy Rules & Requirements by Chapter

### Chapter 1: Application Information, Governance & Scoping (`info`, `new_app`, `existing_app`)
- **`instructions_splash`**: Guidance splash screen explaining scope, lifecycle split, and delegation workflow.
- **`application_description`** (`q3`, `q1`, `q1_other`): Lifecycle stage (`To be built` vs. `Existing app`) and functional domain/business purpose (intended user audience was consolidated with network exposure into `design_hosting:q2` and `hosting:q2`).
- **`stakeholder_identification`** (`q1`/`q1_name` [+30], `q2`/`q2_name` [+30], `q3`/`q3_name` [+25], `q4` LeanIX/CMDB [+15]).
- **`data_classification`** (`q1`–`q4`): Data category, adverse disclosure harm, GDPR personal data category, and GDPR data-subject volume (`q4` depends on `q3`).
- **`availability_classification`** (`q1`): Operational availability tier and Maximum Tolerable Downtime (`> 72h` Low, `24–72h` Medium, `4–24h` High, `< 4h / 24x7` Critical); drives `availability` Asset criticality and Impact (`1–4`) for DDoS, backup/DR, OS patching, and SaaS continuity risk scenarios.
- **`design_hosting`** (`new_app`; `q1`–`q3`): Streamlined planned delivery model, 3-way planned network exposure & user audience (`q2` for Custom/COTS), and planned SaaS vendor certification (`q3` for SaaS).
- **`hosting`** (`existing_app`; `q1`–`q2`, `q4`–`q9`, `q8b` & `_delegate`): Delivery model, 3-way intended users & network exposure (self-hosted only), and primary track readiness/delegation routing.
- **`baseline_splash`**: Transition screen summarizing triggered tracks and delegated respondent handoffs.

### Chapter 2: Identity, Authentication & Access Control (`iam_chapter`)
- **`authentication_and_mfa`** (`baseline`): `q1` 4-way auth mode (Exclusive SSO [+100], Hybrid SSO + local break-glass [+40], Direct local [+0], M2M API [+100], plus `c_planned` [+50]); `q2` local password policy & lockout (+30) and `q3` admin/break-glass MFA (+30), both triggered when `q1` is Hybrid or Direct.
- **`m2m_api_authentication`** (`custom_app`, `cots_app`): Inbound M2M, ESB, message broker, and service-to-service API client authentication — `q1` gating question (`No` [+100] vs. `Yes` [0]); `q2` platform capability (`m2m_auth_capability`: +40/+20/0); `q3` consumer enforcement (`m2m_auth_enforcement`: strictly enforced [+60], permissive/phased consumer migration under time-bound Security Exception [+30], or unenforced [0]). Separates Day-1 ESB authentication support from phased consumer enforcement.
- **`access_control_and_rbac`** (`baseline`): `q1` RBAC/ABAC least privilege, `q2` Enterprise IGA (SailPoint) integration, `q3` periodic access recertifications (`depends_on: q1 == Yes`).
- **`session_management`** (`custom_app`): `q1` cryptographically secure session cookies (`HttpOnly`, `Secure`, `SameSite`) and/or signed short-lived API bearer tokens with logout/inactivity invalidation.

### Chapter 3: Application Vulnerability Defense & Code Hygiene (`app_defenses_chapter`)
- **`owasp_top_10_defenses`** (`custom_app`): Split into `q1` (+50: input validation, parameterized queries/ORMs against SQLi/CMDi/SSRF) and `q2` (+50: output encoding, CSP headers, generic production error handlers).
- **`file_upload_security`** (`custom_app`): `q1` gating question, `q2` magic-byte validation & randomized UUIDs, `q3` malware scanning & isolated non-executable storage (`q2`, `q3` depend on `q1 == Yes`).

### Chapter 4: Cryptography & Secrets Management (`crypto_chapter`)
- **`secrets_management`** (`infra`): `q1` centralized secrets manager (Vault / KMS); zero hardcoded secrets.
- **`data_in_transit`** (`infra`): `q1` TLS 1.2+ with strong cipher suites across external and internal channels.
- **`data_at_rest`** (`infra`): `q1` AES-256 encryption at rest across databases, volumes, and object stores.

### Chapter 5: Secure SDLC & DevSecOps Automation (`sdlc_chapter`)
- **`automated_security_testing`** (`custom_app`): `q1` CI/CD SAST quality gates; `q2` DAST / API scanning prior to release.
- **`supply_chain_and_dependencies`** (`custom_app`): `q1` automated SCA; `q2` audited release SBOM.
- **`code_review_and_ci_cd_integrity`** (`custom_app`): Split into `q1` (+50: mandatory peer code review) and `q2` (+50: repository branch protection rules).
- **`vendor_secure_development`** (`cots_app`): `q1` vendor adherence to recognized secure coding standards (OWASP, ISO 27034, NIST SSDF).

### Chapter 6: API Security & Edge Protections (`api_chapter`)
- **`api_security_and_rate_limiting`** (`internet_facing`): Consolidated public edge & API defense — `q1` (+50: inbound public HTTP/HTTPS traffic routed through **Cloudflare WAF** reverse proxy with managed WAF, anti-DDoS, bot protection, and origin IP restriction); `q2` (+50: API rate limiting, throttling, and payload size quotas).
- **`internal_remote_access_proxy_vpn`** (`internal_internet_exposed`): Remote & contractor access protection — `q1` (+100 / +50 `c_planned`: external Internet access for remote/WFH internal users and/or outsourced contractors restricted exclusively through **Azure App Proxy** [Entra ID pre-auth + MFA/Conditional Access] or corporate **VPN / VDI**, with no direct public origin exposure).

### Chapter 7: Data Protection & Lifecycle Governance (`data_lifecycle_chapter`)
- **`data_exchange`** (`custom_app`, `cots_app`): `q1` external B2B data exchange tracking; `q2` DPA/DTA/NDA contract (`depends_on: q1 == Yes`).
- **`non_prod_data`** (`custom_app`, `cots_app`): `q1` production data in non-prod; `q2` sanitization/masking (+60); `q3` post-test purging (+40) (`q2`, `q3` depend on `q1 == Yes`).
- **`data_destruction`** (`custom_app`, `cots_app`): `q1` data retention & destruction process; `q2` certified cryptographic erasure & policy compliance (`depends_on: q1 == Yes`).

### Chapter 8: Security Logging & Monitoring (`logging_chapter`)
- **`security_event_logging`** (`infra`): `q1` key security event logging; `q2` systematic masking of sensitive data (passwords, tokens, card numbers, PII) across logs.
- **`centralized_monitoring_and_alerting`** (`infra`): `q1` near-real-time SIEM/SOC log forwarding with active alerting rules.

### Chapter 9: Penetration Testing & Resilience (`resilience_chapter`)
- **`penetration_testing_and_vulnerability_management`** (`internet_facing`): `q1` independent annual penetration testing and severity-based remediation SLAs (Critical $\le$ 7d, High $\le$ 30d).
- **`backup_and_disaster_recovery`** (`infra`): Split into `q1` (+50: automated encrypted backups) and `q2` (+50: annual restoration & DR drills against RTO/RPO, `depends_on: q1 == Yes/Planned`).
- **`os_patching`** (`infra`): `q1` automated OS/kernel/host patching; `q2` formal manual patching schedule (`depends_on: q1 == No`); `q3` high-availability zero-downtime patching architecture.
- **`cots_deployment_hardening`** (`cots_app`): `q1` default credentials reset & CIS hardening; `q2` active vendor support (not EOL/EOS); `q3` vendor patch SLA deployment (`depends_on: q2 == Yes`).
- **`software_patchability_and_obsolescence`** (`custom_app`, `cots_app`): `q1` actively supported runtimes/frameworks/DBs (+25); `q2` technical patchability without prohibitive refactoring (+25); `q3` dedicated team capacity/budget for patching SLAs (+25); `q4` EOL tracking & funded upgrade/decommissioning roadmap (+25).

### Chapter 10: SaaS Requirements & Vendor Security Exhibit (`saas_chapter`)
- **Core `saas_app` Track (7 assessable nodes — all SaaS apps)**:
  - `saas_contract_compliance` (`q1` MSA & Security Schedule; `q2` ISO 27001 / SOC 2 Type II certification gate; `q3`/`q3_delegate` uncertified track delegation)
  - `saas_confidentiality_and_data_protection` (`q1` staff NDAs; `q2` encryption in transit & at rest)
  - `saas_iam` (`q1` mandatory MFA for root/admin/break-glass tenant console access)
  - `saas_data_hosting_and_residency` (`q1` EU/EEA hosting; `q2` GDPR Art. 28 DPA; `q3` sub-processor prior notice & objection; `q4` 24–48h breach notification SLA; `q5` DSR assistance & certified exit deletion)
  - `saas_audit_and_compliance` (`q1` right to audit; `q2` independent pentest governance)
  - `saas_pci_dss` (`q1` PCI DSS scope gate; `q2` valid annual AOC; `q3` contractual obligation to maintain PCI DSS compliance — `q2`/`q3` depend on `q1 == Yes`)
  - `saas_non_conformity_remediation` (`q1` contractual remediation plans & termination remedies)
- **Detailed `saas_uncertified` Track (14 assessable nodes — triggered when `saas_contract_compliance:q2 == No`)**:
  - `saas_governance_and_policy` (`q1`–`q2`), `saas_security_awareness` (`q1`–`q2`), `saas_entitlements_and_privileges` (`q1`–`q2`), `saas_logging_and_incidents` (`q1`), `saas_workstation_security` (`q1`–`q2`), `saas_mobile_security` (`q1`), `saas_network_security` (`q1`), `saas_environment_isolation` (`q1`), `saas_secure_development` (`q1`–`q2`), `saas_web_app_security` (`q1`), `saas_vulnerability_remediation_sla` (`q1`), `saas_physical_security` (`q1`), `saas_backup_and_business_continuity` (`q1`–`q2`), `saas_subcontractor_management` (`q1` sub-processor vetting & flow-down; `q2` prohibition on using customer data to train AI/ML models).

---

## 5. Requirements Applicability Matrix (51 Assessable Nodes + 3 Splash Nodes)

| Chapter | Requirement `ref_id` | Implementation Group(s) | Delivery Scope | Exposure Scope | Dynamic Condition (`depends_on`) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **0. Splash** | `instructions_splash` | `info` | All | All | Always visible |
| **1. Profile** | `application_description` (`q3`, `q1`, `q1_other`) | `info` | All | All | `q1_other` depends on `q1 == Other`; `q3` drives Design-Phase vs Existing App workflow |
| **1. Profile** | `stakeholder_identification` (`q1`–`q4` + `_name`) | `info` | All | All | `q1_name`, `q2_name`, `q3_name` depend on `q1`/`q2`/`q3 == Yes` |
| **1. Profile** | `data_classification` (`q1`–`q4`) | `info` | All | All | `q4` (GDPR volume) depends on `q3 != No personal data` |
| **1. Profile** | `availability_classification` (`q1`) | `info` | All | All | Always visible; drives Availability Impact (`1–4`) for outage/DDoS/DR/OS-patching scenarios |
| **1. Profile** | `design_hosting` (`q1`–`q3`) | `new_app` | New Apps (`To be built`) | All | `q2` (3-way exposure) for Custom/COTS; `q3` for SaaS cert; no delegation or operational questions |
| **1. Profile** | `hosting` (`q1`–`q2`, `q4`–`q9`, `q8b`, `_delegate`) | `existing_app` | Existing Apps | All | `q2` (3-way exposure) for Custom/COTS; `q4`–`q9`, `q8b` & `_delegate` route track activation vs specialist delegation |
| **1. Splash** | `baseline_splash` | `existing_app`, `baseline` | Existing Apps | All | Transition screen summarizing tracks & delegates |
| **2. IAM** | `authentication_and_mfa` (`q1`–`q3`) | `baseline` | All | All | `q2`, `q3` depend on `q1 in [Hybrid, Direct]` |
| **2. IAM** | `m2m_api_authentication` (`q1`–`q3`) | `custom_app`, `cots_app` | Custom, COTS | All | `q2` (capability) and `q3` (strict vs. phased enforcement) depend on `q1 == Yes` |
| **2. IAM** | `access_control_and_rbac` (`q1`–`q3`) | `baseline` | All | All | `q3` depends on `q1 == Yes` |
| **2. IAM** | `session_management` (`q1`) | `custom_app` | Custom Only | All | Active in `custom_app` |
| **3. Defenses** | `owasp_top_10_defenses` (`q1`–`q2`) | `custom_app` | Custom Only | All | Active in `custom_app` |
| **3. Defenses** | `file_upload_security` (`q1`–`q3`) | `custom_app` | Custom Only | All | `q2`, `q3` depend on `q1 == Yes` |
| **4. Crypto** | `secrets_management` (`q1`) | `infra` | Custom, COTS | All | Active in `infra` |
| **4. Crypto** | `data_in_transit` (`q1`) | `infra` | Custom, COTS | All | Active in `infra` |
| **4. Crypto** | `data_at_rest` (`q1`) | `infra` | Custom, COTS | All | Active in `infra` |
| **5. SDLC** | `automated_security_testing` (`q1`–`q2`) | `custom_app` | Custom Only | All | Active in `custom_app` |
| **5. SDLC** | `supply_chain_and_dependencies` (`q1`–`q2`) | `custom_app` | Custom Only | All | Active in `custom_app` |
| **5. SDLC** | `code_review_and_ci_cd_integrity` (`q1`–`q2`) | `custom_app` | Custom Only | All | Active in `custom_app` |
| **5. SDLC** | `vendor_secure_development` (`q1`) | `cots_app` | COTS Only | All | Active in `cots_app` |
| **6. API** | `api_security_and_rate_limiting` (`q1`–`q2`) | `internet_facing` | Custom, COTS | **Public Internet-Facing** | Active in `internet_facing` (Cloudflare WAF + API rate limiting) |
| **6. API** | `internal_remote_access_proxy_vpn` (`q1`) | `internal_internet_exposed` | Custom, COTS | **Internal Internet-Exposed (WFH / Contractors)** | Active in `internal_internet_exposed` (Azure App Proxy or corporate VPN / VDI) |
| **7. Lifecycle** | `data_exchange` (`q1`–`q2`) | `custom_app`, `cots_app` | Custom, COTS | All | `q2` depends on `q1 == Yes` |
| **7. Lifecycle** | `non_prod_data` (`q1`–`q3`) | `custom_app`, `cots_app` | Custom, COTS | All | `q2`, `q3` depend on `q1 == Yes` |
| **7. Lifecycle** | `data_destruction` (`q1`–`q2`) | `custom_app`, `cots_app` | Custom, COTS | All | `q2` depends on `q1 == Yes` |
| **8. Logging** | `security_event_logging` (`q1`–`q2`) | `infra` | Custom, COTS | All | Active in `infra` |
| **8. Logging** | `centralized_monitoring_and_alerting` (`q1`) | `infra` | Custom, COTS | All | Active in `infra` |
| **9. Resilience** | `penetration_testing_and_vulnerability_management` (`q1`) | `internet_facing` | Custom, COTS | **Internet-Facing** | Active in `internet_facing` |
| **9. Resilience** | `backup_and_disaster_recovery` (`q1`–`q2`) | `infra` | Custom, COTS | All | `q2` depends on `q1 in [Yes, Planned]` |
| **9. Resilience** | `os_patching` (`q1`–`q3`) | `infra` | Custom, COTS | All | `q2` depends on `q1 == No` |
| **9. Resilience** | `cots_deployment_hardening` (`q1`–`q3`) | `cots_app` | COTS Only | All | `q3` depends on `q2 == Yes` |
| **9. Resilience** | `software_patchability_and_obsolescence` (`q1`–`q4`) | `custom_app`, `cots_app` | Custom, COTS | All | Active for all self-hosted apps |
| **10. SaaS** | `saas_contract_compliance` (`q1`–`q3`, `q3_delegate`) | `saas_app` | SaaS Only | All | `q3`/`q3_delegate` depend on `q2 == No` (uncertified vendor) |
| **10. SaaS** | `saas_confidentiality_and_data_protection` (`q1`–`q2`) | `saas_app` | SaaS Only | All | Active in `saas_app` |
| **10. SaaS** | `saas_iam` (`q1`) | `saas_app` | SaaS Only | All | Active in `saas_app` |
| **10. SaaS** | `saas_data_hosting_and_residency` (`q1`–`q5`) | `saas_app` | SaaS Only | All | Active in `saas_app` (EU residency + GDPR Art. 28) |
| **10. SaaS** | `saas_audit_and_compliance` (`q1`–`q2`) | `saas_app` | SaaS Only | All | Active in `saas_app` |
| **10. SaaS** | `saas_pci_dss` (`q1`–`q3`) | `saas_app` | SaaS Only | All | `q2`, `q3` depend on `q1 == Yes` |
| **10. SaaS** | `saas_non_conformity_remediation` (`q1`) | `saas_app` | SaaS Only | All | Active in `saas_app` |
| **10. SaaS** | `saas_governance_and_policy` (`q1`–`q2`) | `saas_uncertified` | Uncertified SaaS | All | Active in `saas_uncertified` |
| **10. SaaS** | `saas_security_awareness` (`q1`–`q2`) | `saas_uncertified` | Uncertified SaaS | All | Active in `saas_uncertified` |
| **10. SaaS** | `saas_entitlements_and_privileges` (`q1`–`q2`) | `saas_uncertified` | Uncertified SaaS | All | Active in `saas_uncertified` |
| **10. SaaS** | `saas_logging_and_incidents` (`q1`) | `saas_uncertified` | Uncertified SaaS | All | Active in `saas_uncertified` |
| **10. SaaS** | `saas_workstation_security` (`q1`–`q2`) | `saas_uncertified` | Uncertified SaaS | All | Active in `saas_uncertified` |
| **10. SaaS** | `saas_mobile_security` (`q1`) | `saas_uncertified` | Uncertified SaaS | All | Active in `saas_uncertified` |
| **10. SaaS** | `saas_network_security` (`q1`) | `saas_uncertified` | Uncertified SaaS | All | Active in `saas_uncertified` |
| **10. SaaS** | `saas_environment_isolation` (`q1`) | `saas_uncertified` | Uncertified SaaS | All | Active in `saas_uncertified` |
| **10. SaaS** | `saas_secure_development` (`q1`–`q2`) | `saas_uncertified` | Uncertified SaaS | All | Active in `saas_uncertified` |
| **10. SaaS** | `saas_web_app_security` (`q1`) | `saas_uncertified` | Uncertified SaaS | All | Active in `saas_uncertified` |
| **10. SaaS** | `saas_vulnerability_remediation_sla` (`q1`) | `saas_uncertified` | Uncertified SaaS | All | Active in `saas_uncertified` |
| **10. SaaS** | `saas_physical_security` (`q1`) | `saas_uncertified` | Uncertified SaaS | All | Active in `saas_uncertified` |
| **10. SaaS** | `saas_backup_and_business_continuity` (`q1`–`q2`) | `saas_uncertified` | Uncertified SaaS | All | Active in `saas_uncertified` |
| **10. SaaS** | `saas_subcontractor_management` (`q1`–`q2`) | `saas_uncertified` | Uncertified SaaS | All | Active in `saas_uncertified` (`q2`: AI training prohibition) |
| **End** | `thank_you_splash` | All 11 IGs | All | All | Always visible |

---

## 6. Auditor Quick Verification Checklist

1. **Custom In-House Application (`hosting:q1 == Custom`)**:
   - `baseline` (2), `custom_app` (10), and `infra` (7) active → **24 assessable nodes** (Internal/M2M), **26** (Public Internet-Facing with `internet_facing`), or **25** (Internal Internet-Exposed with `internal_internet_exposed`). Chapter 10 (`saas_app`/`saas_uncertified`) and `cots_app` are excluded.
2. **Bought / COTS Application (`hosting:q1 == Bought`)**:
   - `baseline` (2), `cots_app` (6), and `infra` (7) active → **20 assessable nodes** (Internal/M2M), **22** (Public Internet-Facing), or **21** (Internal Internet-Exposed). Source-code nodes (`session_management`, `owasp_top_10_defenses`, `file_upload_security`, CI/CD SAST/SCA/code review) and Chapter 10 are excluded.
3. **SaaS Platform (`hosting:q1 == SaaS`)**:
   - Certified SaaS (`saas_contract_compliance:q2 == Yes`): `info` (4) + `existing_app` (1) + `baseline` (2) + `saas_app` (7) = **14 assessable nodes**.
   - Uncertified SaaS (`saas_contract_compliance:q2 == No`): adds `saas_uncertified` (14) = **28 assessable nodes**. Self-hosted chapters (`custom_app`, `cots_app`, `infra`, `internet_facing`, `internal_internet_exposed`) are excluded.
4. **Data & Availability Classification (`data_classification` & `availability_classification`)**:
   - Technical questions are **never hidden** based on sensitivity or criticality; `data_classification` drives Confidentiality Impact (`1–4`) while `availability_classification` independently drives Availability Impact (`1–4`) for DDoS, backup/DR, OS patching, and SaaS continuity scenarios (and per-objective `P1`–`P4` design-phase pre-prioritization).
5. **Design-Phase / Greenfield Application (`application_description:q3 == To be built`)**:
   - Verify applicable controls are provisioned in `to_do` status (`--design-controls`, Asset `lifecycle_stage` → `implementing`), `c_planned` answers do not create false-positive Audit Findings, any control marked `deprecated` raises a full or partial-decline Risk Scenario (`--evaluate-design`), and the Go-Live gate (`--check-go-live` / `--promote-to-production`) validates readiness before transitioning to `Existing app` (`active`).
