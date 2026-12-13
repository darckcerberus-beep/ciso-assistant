# AppSec Framework (`YML/appsec.yml`) Questions & Risk Evaluation Improvement Plan

**Last Updated**: December 11, 2026  
**Current Consolidated Framework Version**: [`YML/appsec.yml`](../YML/appsec.yml) (**v72**, self-contained — legacy `appsec_manual.yml` and `appsec_objects.yml` were merged and removed)  
**Current Scope**: 64 requirement nodes (51 assessable), 121 questions, 11 Implementation Groups, 46 risk scenarios, 28 reference controls, 9 threats, 20 vulnerabilities  
**Affected Files**:
- [YML/appsec.yml](../YML/appsec.yml) *(Self-Contained AppSec Framework & Risk Objects)*
- [docs/design_phase_controls_guide.md](design_phase_controls_guide.md) *(Design-Phase `To be built` vs. `Existing app` Split)*
- [docs/appsec_policy_applicability_matrix.md](appsec_policy_applicability_matrix.md)
- [docs/appsec_manual_conditional_ig_graph.md](appsec_manual_conditional_ig_graph.md)
- [docs/appsec_questions_cases.md](appsec_questions_cases.md)
- [test_data/app_appsec_*.yml](../test_data/)
- [tests/test_yaml_integrity.py](../tests/test_yaml_integrity.py)
- [tests/test_design_phase_controls.py](../tests/test_design_phase_controls.py)
- [tests/test_application_scenarios.py](../tests/test_application_scenarios.py)

---

## 1. Executive Summary

Following the alignment of the legacy `appsec_manual.yml` and `appsec.yml` variants (subsequently consolidated into the single self-contained [`YML/appsec.yml`](../YML/appsec.yml)), a deep review of the **questionnaire design, conditional branching (`depends_on`), scoring mathematics, and risk scenario linkage** identified five high-impact areas for improvement:

1. **Scoring Math & Unreachable Risk Likelihoods**: Fix dead-weight question weights (such as `non_prod_data:q3` with `+10`, which can never alter risk likelihood under the `4 - ((score - 1) // 25)` formula) and eliminate binary `0 / 100` jumps that make Likelihood 2 (*Rather unlikely*) and Likelihood 3 (*Likely*) unreachable across 21 single-question requirements.
2. **Missing Conditional (`depends_on`) Branching**: Prevent moot follow-up questions from being asked when a prerequisite control is absent (e.g., asking if vendor patches are applied within 14-day SLAs when the COTS software is End-of-Life (`cots_deployment_hardening:q2 == No`)).
3. **Unlinked Requirements in Risk Evaluation**: Connect the 19 assessable requirement nodes that previously had no effect on any risk scenario in `objects.risk_scenarios`.
4. **Real-World Architecture & Profiling Gaps**: Account for hybrid authentication (Enterprise SSO + local break-glass admin accounts), machine-to-machine (mTLS/OAuth2) APIs, stateless token sessions, and **Application Availability / Business Criticality** profiling in Chapter 1.
5. **Compound (Double-Barreled) Questions & UX Consistency**: Split multi-control Yes/No questions (such as `backup_and_disaster_recovery:q1` and `owasp_top_10_defenses:q1`) and standardize `Yes` (`c1`) vs. `No` (`c2`) choice ordering across all nodes.

```mermaid
flowchart TD
    subgraph P1["Phase 1: Scoring Math & Conditional Logic (Quick Wins)"]
        A1["Rebalance non_prod_data (q2: 60, q3: 40)"]
        A2["Add missing depends_on (COTS EOL, RBAC, Logging)"]
        A3["Standardize c1=Yes / c2=No choice order"]
    end

    subgraph P2["Phase 2: Question Granularity & Real-World Architecture"]
        B1["Support Hybrid SSO + Local Break-Glass Admin in authentication_and_mfa"]
        B2["Support stateless JWT/OAuth2 tokens in session_management"]
        B3["Split compound questions (Backups & DR, OWASP Top 10, Code Review/CI)"]
    end

    subgraph P3["Phase 3: Risk Scenario Linkage & Availability Profiling"]
        C1["Add availability_classification in Chapter 1 & criticality_mapping"]
        C2["Map DoS, Backup & OS Patching scenarios to Availability impact"]
        C3["Link orphaned self-hosted & SaaS requirements to risk scenarios"]
    end

    P1 --> P2 --> P3
```

---

## 2. Phase 1: Scoring Mathematics & Conditional (`depends_on`) Fixes

### 2.1 Fix Dead-Weight Scoring in `non_prod_data` (`q2` & `q3`)
- **Current Issue**:
  - Likelihood is calculated from the requirement score (`0..100`) using:
    $$\text{Likelihood} = \min\left(4, \max\left(1, 4 - \left\lfloor\frac{\text{score} - 1}{25}\right\rfloor\right)\right)$$
    - `0–25` $\rightarrow$ **Likelihood 4** (*Very likely*)
    - `26–50` $\rightarrow$ **Likelihood 3** (*Likely*)
    - `51–75` $\rightarrow$ **Likelihood 2** (*Rather unlikely*)
    - `76–100` $\rightarrow$ **Likelihood 1** (*Unlikely*)
  - In `non_prod_data`, when production data is used in non-production (`q1 = Yes, +0`):
    - `q2` (*"How do you protect them?"*) awards **`+90`** for Hashing, Pseudonymisation, Encryption, or Masking.
    - `q3` (*"Do you clean the prod data after use in non-prod?"*) awards **`+10`** for `"Yes"`.
  - **Mathematical Defect**: `q3` (`+10`) **can never change the computed likelihood**:
    - `q2 = No protection (0)` + `q3 = No (0)` = `0` (**L4**) vs. `q2 = No protection (0)` + `q3 = Yes (10)` = `10` (**still L4**).
    - `q2 = Masked (90)` + `q3 = No (0)` = `90` (**L1**) vs. `q2 = Masked (90)` + `q3 = Yes (10)` = `100` (**still L1**).
- **Planned Fix**:
  - Change `non_prod_data:q2` protective choices (`c2`–`c5`) from `add_score: 90` to **`add_score: 60`**.
  - Change `non_prod_data:q3` (`"Yes"`) from `add_score: 10` to **`add_score: 40`**.
  - **New Behavior**:
    - Sanitized + Purged (`60 + 40 = 100`) $\rightarrow$ **Likelihood 1**
    - Sanitized but Retained indefinitely (`60 + 0 = 60`) $\rightarrow$ **Likelihood 2**
    - Unsanitized but Purged after test (`0 + 40 = 40`) $\rightarrow$ **Likelihood 3**
    - Unsanitized and Retained (`0 + 0 = 0`) $\rightarrow$ **Likelihood 4**

### 2.2 Fix `stakeholder_identification` Bucket Boundary
- **Current Issue**:
  - `stakeholder_identification` has 4 questions (`q1`–`q4`), each worth `25` points.
  - Because `score = 25` falls into the `1–25` bucket (`(25 - 1) // 25 = 0`), having 1 designated stakeholder (`25` pts) yields **Likelihood 4**, identical to having 0 stakeholders (`0` pts).
- **Planned Fix**:
  - Weight the core operational owners slightly higher (`q1` Business Contact: `30`, `q2` IT Contact: `30`, `q3` Data Owner: `25`, `q4` CMDB/Inventory Update: `15`) so that having at least one primary owner (`30` pts) moves likelihood from **L4** to **L3**, having two owners (`55–60` pts) moves to **L2**, and full governance (`85–100` pts) achieves **L1**.

### 2.3 Add Missing `depends_on` Conditions
Several follow-up questions are currently displayed even when the parent answer renders them moot:

1. **`cots_deployment_hardening:q3` (Vendor Patch Deployment SLAs)**:
   - *Current*: Asked even when `q2` (*"Does the COTS software actively receive security patches... not EOL/EOS?"*) is `"No"`. If software is End-of-Life and receives no patches from the vendor, asking if published vendor patches are deployed within 14 days is contradictory.
   - *Fix*: Add `depends_on: cots_deployment_hardening:q2 == c1 ("Yes")` on `q3`.
2. **`access_control_and_rbac:q2` & `q3` (IGA Integration & Role Recertification)**:
   - *Current*: Asked even when `q1` (*"Have you defined roles and permissions for the application?"*) is `"No"`.
   - *Fix*: Add `depends_on: access_control_and_rbac:q1 == c1 ("Yes")` on both `q2` and `q3`.
3. **`security_event_logging:q2` (Log Sanitization / Masking)**:
   - *Current*: Asked even when `q1` (*"Does the application log key security events?"*) is `"No"`.
   - *Fix*: Add `depends_on: security_event_logging:q1 == c1 ("Yes")` on `q2` (or rephrase `q2` to cover application error/diagnostic logs as well).

### 2.4 Standardize `Yes` / `No` Choice Ordering
- **Current Issue**:
  - In 95% of questions across the framework, `c1` is `"Yes"` (`#33a745`) and `c2` is `"No"` (`#dc3545`).
  - However, in **`non_prod_data:q3`** and **`data_destruction:q1` & `q2`**, the order is inverted (`c1` is `"No"`, `c2` is `"Yes"`).
- **Planned Fix**:
  - Standardize `c1 = "Yes"` and `c2 = "No"` across `non_prod_data:q3`, `data_destruction:q1`, and `data_destruction:q2` (updating `depends_on` choice URNs accordingly).

---

## 3. Phase 2: Real-World Architecture & Question Granularity

### 3.1 Hybrid Authentication & Break-Glass Admin Accounts (`authentication_and_mfa`)
- **Current Issue**:
  - `authentication_and_mfa:q1` forces a strict binary choice:
    - `c1`: `"Enterprise SSO (SAML 2.0 / OIDC federated IdP)"` (`+100`, skips `q2` and `q3`)
    - `c2`: `"Direct / Local application authentication (Username & Password)"` (`+0`, triggers `q2` and `q3`)
  - **Gap 1 (Hybrid SSO + Local Admin/Break-Glass)**: Most enterprise applications integrated with SSO still maintain local administrator or break-glass accounts. Selecting `c1` awards `100` immediately without verifying whether local admin/break-glass accounts enforce strong passwords and MFA (whereas `saas_iam:q1` explicitly checks break-glass/admin MFA).
  - **Gap 2 (Machine-to-Machine / Public Apps)**: Microservices or APIs without human login (using mTLS or OAuth2 Client Credentials) and unauthenticated public portals have no accurate choice in `q1`.
- **Planned Fix**:
  - Update `authentication_and_mfa:q1` choices:
    - `c1`: `"Enterprise SSO exclusively (SAML 2.0 / OIDC federated IdP, with no local accounts)"` (`+100`)
    - `c2`: `"Hybrid: Enterprise SSO for users, with local admin / break-glass or external accounts"` (`+40`, triggers `q2` (`+30`) and `q3` (`+30`))
    - `c3`: `"Direct / Local application authentication only (Username & Password)"` (`+0`, triggers `q2` (`+30`) and `q3` (`+30`), max score `60` = Likelihood 2 because Enterprise SSO is not used)
    - `c4`: `"Machine-to-Machine / API only (mTLS, OAuth2 Client Credentials, or signed tokens; no interactive user login)"` (`+100`)

### 3.2 Support Stateless Token Architectures in `session_management`
- **Current Issue**:
  - `session_management:q1` asks: *"Are session tokens cryptographically secure, transmitted with secure cookie flags (HttpOnly, Secure, SameSite), and invalidated on logout or inactivity?"*
  - Pure REST/GraphQL APIs and mobile backends using short-lived OAuth2/OIDC Bearer tokens (`Authorization: Bearer`) do not use browser cookies.
- **Planned Fix**:
  - Split `session_management` into 2 questions or expand wording to cover both cookie-based sessions (`HttpOnly`, `Secure`, `SameSite`) and token-based APIs (cryptographically signed short-lived JWT/opaque tokens with strict expiration and revocation/refresh rotation).

### 3.3 Split Compound (Double-Barreled) `100`-Point Questions
Single Yes/No questions worth `100` points that bundle multiple independent controls force respondents into an all-or-nothing answer and prevent intermediate likelihoods (L2/L3):

| Requirement Node | Current Single Question (`100` pts) | Proposed Split (`50` + `50` pts or 3-Tier Maturity) |
| :--- | :--- | :--- |
| **`backup_and_disaster_recovery`** | Bundles automated encrypted backups **and** annual restoration testing (unlike `saas_backup_and_business_continuity`, which splits them). | **`q1` (`+50`)**: Are automated and encrypted backups maintained for application state and databases?<br>**`q2` (`+50`, `depends_on: q1 == Yes`)**: Are backup restoration and disaster recovery drills tested at least annually against documented RTO/RPO targets? |
| **`owasp_top_10_defenses`** | Bundles input validation, parameterized queries, output encoding, and error handling into 1 question. | **`q1` (`+50`)**: Are server-side input validation and parameterized queries/ORMs enforced to prevent injection flaws (SQLi, command injection, SSRF)?<br>**`q2` (`+50`)**: Are context-aware output encoding, security headers (CSP), and generic production error handlers enforced to prevent XSS and stack-trace leakage? |
| **`code_review_and_ci_cd_integrity`** | Bundles peer code review and repository branch protection rules. | **`q1` (`+50`)**: Are mandatory peer code reviews enforced prior to merging changes?<br>**`q2` (`+50`)**: Do repository branch protection rules block direct commits, force-pushes, and failing CI status checks on deployment branches? |
| **`api_security_and_rate_limiting`** | Bundles Edge WAF/bot protection and application/API rate limiting. | **`q1` (`+50`)**: Are internet-facing endpoints fronted by an Edge WAF and anti-DDoS / bot protection?<br>**`q2` (`+50`)**: Are API rate limiting, throttling, and payload size quotas enforced to prevent scraping and resource exhaustion? |

---

## 4. Phase 3: Risk Scenario Linkage & Multi-Dimensional Impact

### 4.1 Add Availability / Business Criticality Profiling in Chapter 1
- **Current Issue**:
  - In [`YML/appsec.yml`](../YML/appsec.yml), `criticality_mapping` only maps `confidentiality` (`data_classification`), leaving `availability: {}` and `integrity: {}` empty.
  - Consequently, pure availability and business continuity scenarios — **Scenario 13** (*API abuse and denial of service*), **Scenario 15** (*Catastrophic data loss due to unverified backups*), and **Scenario 21** (*Host or OS compromise via unpatched system vulnerabilities*) — derive their impact solely from data confidentiality. A mission-critical public storefront or routing service processing `Public` data receives **Impact = 1 (Minor)** for a catastrophic outage.
- **Planned Fix**:
  1. Add `availability_classification` (`ref_id: availability_classification`, `implementation_groups: ["info"]`) under Chapter 1 (`info`) with 4 RTO/MTD tiers (`Low / Non-Critical`, `Medium`, `High`, `Critical / Mission-Critical`).
  2. Populate `criticality_mapping.availability` and set `test_metadata.availability_node_ref: "availability_classification"`.
  3. Point the `impact` of availability-driven scenarios (`prolonged_outage_data_loss`, `api_abuse_and_denial_of_service`, and optionally `saas_backup_and_business_continuity`) to `availability_classification`.

### 4.2 Connect Unlinked Requirements to Risk Scenarios
Previously, **19 out of 34 assessable requirements** were not referenced by any risk scenario's `likelihood` (now resolved with 46 linked scenarios in [`YML/appsec.yml`](../YML/appsec.yml)):

| Track | Unlinked Requirement Node(s) | Recommended Risk Scenario Linkage |
| :--- | :--- | :--- |
| **`custom_app`** | `session_management` | Link to a dedicated scenario (*Session hijacking and token replay*) or combine into Scenario 8 (`account_takeover_via_weak_auth`). |
| **`custom_app` / `cots_app`** | `automated_security_testing`, `code_review_and_ci_cd_integrity`, `vendor_secure_development` | Link to a dedicated SDLC scenario (*Deployment of undetected code vulnerabilities due to missing SDLC security gates*). |
| **`infra`** | `security_event_logging` | Link to a dedicated scenario (*Sensitive data exposure in logs or missing forensic audit trail*) alongside Scenario 14 (`centralized_monitoring_and_alerting`). |
| **`saas_app`** | `saas_data_hosting_and_residency` | Link to a dedicated GDPR/Residency scenario (*Unlawful cross-border data transfer and residency non-compliance*) so certified SaaS apps are evaluated on residency (currently Scenario 18 only checks `saas_environment_isolation` in `saas_uncertified`). |
| **`saas_app`** | `saas_pci_dss` | Link to a conditional PCI scenario (*Non-compliant cardholder data processing in SaaS environment*) when `saas_pci_dss:q1 == Yes`. |
| **`saas_uncertified`** | `saas_logging_and_incidents`, `saas_backup_and_business_continuity`, `saas_subcontractor_management`, `saas_secure_development`, `saas_web_app_security`, `saas_network_security`, `saas_workstation_security`, `saas_mobile_security`, `saas_governance_and_policy`, `saas_security_awareness`, `saas_physical_security` | Map key operational SaaS controls (`saas_logging_and_incidents`, `saas_backup_and_business_continuity`, `saas_subcontractor_management`) to corresponding SaaS risk scenarios so uncertified vendor gaps directly drive risk levels. |

---

## 5. Implementation Checklist & Verification Plan

- [x] **Step 1 (Phase 1 — Scoring & `depends_on`) [COMPLETED]**:
  - Update `non_prod_data` (`q2: 60`, `q3: 40`), `stakeholder_identification` weights, `cots_deployment_hardening:q3` `depends_on`, `access_control_and_rbac:q3` `depends_on`, and `security_event_logging:q2` rephrasing in [`YML/appsec.yml`](../YML/appsec.yml).
  - Standardize `c1 = "Yes"` / `c2 = "No"` choice order in `non_prod_data:q3` and `data_destruction:q1`/`q2`.
- [x] **Step 2 (Phase 2 — Question Granularity & Hybrid Auth) [COMPLETED]**:
  - Expand `authentication_and_mfa:q1` choices for hybrid SSO + local break-glass (`+40`) and machine-to-machine APIs (`+100`), re-weighting `q2` and `q3` to `+30` / `+30`.
  - Support stateless token architectures in `session_management:q1` (session identifiers and API bearer tokens).
  - Split compound questions into two 50+50 point questions in `backup_and_disaster_recovery` (`q2` depends on `q1:c1`), `owasp_top_10_defenses`, `code_review_and_ci_cd_integrity`, and `api_security_and_rate_limiting`.
  - Synchronize all 15 application profiles in `test_data/` and verify 100% automated test suite passing.
- [x] **Step 3 (Phase 3 — Risk Scenario Linkage, Consolidation, Design-Phase Split & Availability Profiling) [COMPLETED]**:
  - [x] **Availability & Business Criticality Classification (`YML/appsec.yml` v72) [COMPLETED]**:
    - Added `availability_classification` (`info` IG, 4 RTO/MTD tiers) to Chapter 1, populated `criticality_mapping.availability` (`0..3`), set `test_metadata.availability_node_ref: "availability_classification"`, and routed the 4 availability-driven risk scenarios (`api_abuse_and_denial_of_service`, `prolonged_outage_data_loss`, `os_and_host_unpatched_vulnerability`, and `saas_service_disruption_and_data_loss`) to `availability_classification`.
    - Implemented `derive_availability_impact`, non-clobbering Asset `confidentiality`/`availability` criticality sync in `compliance.py`, per-objective design control pre-prioritization & declined-control impact resolution in `examples_manager.py`, and graceful fallback to `data_classification` on legacy assessments.
  - [x] **100% Risk Scenario Linkage & Consolidation into Self-Contained `YML/appsec.yml` (v65) [COMPLETED]**:
    - Consolidated `appsec_manual.yml` and `appsec_objects.yml` into a single self-contained [`YML/appsec.yml`](../YML/appsec.yml) (v65) with **48 assessable requirement nodes**, **115 questions**, and **45 risk scenarios** (including `software_patchability_and_obsolescence`, `saas_subcontractor_management:q2` AI training prohibition, `saas_pci_dss:q3`, and merged edge WAF/reverse proxy in `api_security_and_rate_limiting`).
    - Added **Design-Phase (`To be built`) vs. Existing App (`Existing app`) split** via `application_description:q3`, 77 `c_planned` (*"Designed / Planned for Go-Live"*) choices, `--design-controls` / `--evaluate-design` CLI & Web UI endpoints, and reference profile `test_data/app_appsec_new_design.yml`.
  - [x] **Full Security by Design Workflow & `internal_internet_exposed` Track (`YML/appsec.yml` v71) [COMPLETED]**:
    - Expanded self-hosted network exposure (`design_hosting:q2` & `hosting:q2`, consolidating intended users from removed `application_description:q2`) into 3 tiers: Internal/M2M (`c1`), Public Internet-Facing (`c2` → `internet_facing`, Cloudflare WAF), and Internal Internet-Exposed for WFH/contractors (`c3` → `internal_internet_exposed`, `hosting:q8b`/`q8b_delegate`, `internal_remote_access_proxy_vpn`, `azure_app_proxy_or_vpn`, and risk scenario `unprotected_internal_internet_exposure`).
    - Upgraded to **63 requirement nodes (50 assessable)**, **120 questions**, **11 Implementation Groups**, **11 IG dependencies**, **78 `c_planned`** (*"Remediation planned / In progress"*) choices, **46 risk scenarios**, **28 reference controls**, **9 threats**, and **20 vulnerabilities**.
    - Completed end-to-end Security by Design orchestration: P1–P4 pre-prioritization of design controls from Data Classification, full & partial `deprecated` decline risk scoring, read-only Go-Live readiness gate (`--check-go-live`), zero-data-loss production promotion (`--promote-to-production`), automatic Asset `lifecycle_stage` materialization (`planned` → `implementing` → `active`), and dedicated Web UI **Security by Design (New Apps)** workspace (`tab-sbd`).
- [x] **Step 4 (Sync Docs & Examples) [COMPLETED]**:
  - Synchronized [README.md](../README.md), [FEATURES_OVERVIEW.md](../FEATURES_OVERVIEW.md), [docs/appsec_questions_cases.md](appsec_questions_cases.md), [docs/appsec_policy_applicability_matrix.md](appsec_policy_applicability_matrix.md), [docs/appsec_manual_conditional_ig_graph.md](appsec_manual_conditional_ig_graph.md), [docs/design_phase_controls_guide.md](design_phase_controls_guide.md), [docs/risk_assessment_and_scenarios_logic.md](risk_assessment_and_scenarios_logic.md), [docs/control_priority_logic.md](control_priority_logic.md), and [docs/framework_snapshots_guide.md](framework_snapshots_guide.md).
