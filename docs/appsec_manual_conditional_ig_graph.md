# Conditional Implementation Group (IG) Graph & Application Example Suite — Self-Contained AppSec Framework

This document details the complete conditional Implementation Group (IG) state machine, intra-node question dependencies (`depends_on`), requirement scoping, risk scenario scoping, and Design-Phase lifecycle split for **`YML/appsec.yml`** (**Application Security Assessment Framework [AppSec], v72**).

> [!NOTE]
> **Self-Contained Unified Framework**: `YML/appsec.yml` is the single self-contained AppSec library (legacy split files `YML/appsec_manual.yml` and `YML/appsec_objects.yml` have been consolidated and removed). It defines **64 requirement nodes** (**51 assessable nodes**), **121 questions**, **11 Implementation Groups**, **11 `implementation_groups_dependencies` rules**, **46 risk scenarios**, **28 reference controls**, **9 threats**, and **20 vulnerabilities**.
> - **Lifecycle Stage (`application_description:q3`)**:
>   - `c1` (`To be built`) → triggers **`new_app`** (`design_hosting` only: planned delivery model, 3-way network exposure & user audience, and SaaS certification). **Skips operational "what is in place" questions, `hosting:q4`–`q9` / `q8b` ("who can answer") delegation questions, and `baseline_splash`**; operational tracks are suppressed from `pending_dependencies` and instead used by `--design-controls` to provision a pre-prioritized `to_do` control checklist. When ready to launch, `--promote-to-production` flips `q3` → `Existing app`, carries over `design_hosting` → `hosting`, swaps `new_app` → `existing_app`, and updates Asset `lifecycle_stage` → `active`. See [Design-Phase Controls Guide](design_phase_controls_guide.md).
>   - `c2` (`Existing app`) → triggers **`existing_app`** (`hosting` with `q1`–`q2`, `q4`–`q9`, `q8b`, `_delegate` fields, and `baseline_splash`).
> - **Profiling Questions (`hosting:q1`–`q2`)**: Determine the delivery model and 3-way network exposure / user audience (Internal/M2M only, Public Internet-Facing, or Internal Internet-Exposed for WFH & outsourced contractors) without directly activating operational implementation groups.
> - **Dynamic Track Assignment Questions (`hosting:q4`–`q9`, `hosting:q8b` in Chapter 1, `saas_contract_compliance:q3` in Chapter 10)**: Unlocked via intra-node `depends_on`.
>   - If respondent selects `c1` (*"I can answer this track"*): CISO Assistant triggers the Implementation Group dynamically via `select_implementation_groups: ["<track>"]`. The track is active and omitted from `pending_dependencies`.
>   - If respondent selects `c2` (*"Somebody else has to answer this track"*): `select_implementation_groups` is absent. Dedicated text field (`_delegate`) appears dynamically so the respondent can designate who can answer (name, email, or team). The track remains pending in the orchestrator under `pending_dependencies`, enriched with the delegate contact information for dispatching via `--assign-groups` / Menu Option 14 / Web UI.

---

## 1. Implementation Groups Overview (11 Total)

| IG `ref_id` | IG Name | `default_selected` | Activation Mode | Assessable Nodes |
| :--- | :--- | :---: | :--- | :---: |
| `info` | **Application information & Governance** | `true` | Always active initially (`always_selectable_groups`) | **4** |
| `new_app` | **New Application Profiling (To Be Built)** | `false` | Triggered by `application_description:q3` $= c_1$ (*To be built*) | **1** (`design_hosting`) |
| `existing_app` | **Existing Application Profiling & Track Assignment** | `false` | Triggered by `application_description:q3` $= c_2$ (*Existing app*) | **1** (`hosting`) |
| `baseline` | **Application Security Baseline** | `false` | Triggered by `hosting:q1` $\in \{c_1, c_2, c_3\}$ (Existing app) | **2** |
| `custom_app` | **Custom Software Track (In-house Development)** | `false` | Triggered by `hosting:q1` $= c_1$ (Existing app) | **10** *(6 exclusive + 4 shared with `cots_app`)* |
| `cots_app` | **Bought Software Track (COTS / Vendor Package)** | `false` | Triggered by `hosting:q1` $= c_2$ (Existing app) | **6** *(2 exclusive + 4 shared with `custom_app`)* |
| `infra` | **Infrastructure & Hosting Security Track** | `false` | Triggered by `hosting:q1` $\in \{c_1, c_2\}$ (Existing app) | **7** |
| `internet_facing` | **Internet-Facing Application Track** | `false` | Triggered by `hosting:q2` $= c_2$ (Public / External users — Cloudflare WAF) | **2** |
| `internal_internet_exposed` | **Internal Internet-Exposed Application Track** | `false` | Triggered by `hosting:q2` $= c_3$ (Internal WFH / Outsourced contractors — Azure App Proxy or VPN / VDI) | **1** (`internal_remote_access_proxy_vpn`) |
| `saas_app` | **SaaS Application Track** | `false` | Triggered by `hosting:q1` $= c_3$ (Existing app) | **7** |
| `saas_uncertified` | **Uncertified SaaS Vendor Track (Detailed Security Assessment)** | `false` | Triggered by `saas_contract_compliance:q2` $= c_2$ (in `saas_app`) | **14** |

> [!NOTE]
> Four requirement nodes (`data_exchange`, `non_prod_data`, `data_destruction`, and `software_patchability_and_obsolescence`) belong to both `custom_app` and `cots_app`. Total distinct assessable requirement nodes across all 11 Implementation Groups: $4 + 1 + 1 + 2 + 6 + 2 + 4 + 7 + 2 + 1 + 7 + 14 = \mathbf{51}$ (46 security requirement nodes + 5 profiling nodes: `application_description`, `data_classification`, `availability_classification`, `design_hosting`, `hosting`).

---

## 2. Conditional IG Decision & Dependency Graph

Framework-level `implementation_groups_dependencies` rules originate from **`hosting`** (`urn:intuitem:risk:req_node:appsec:hosting`) inside the **`existing_app`** Implementation Group, and from **`saas_contract_compliance`** (`urn:intuitem:risk:req_node:appsec:saas_contract_compliance`) in the **`saas_app`** Implementation Group:

```mermaid
flowchart TD
    Start(["Audit Initialized<br/>Active IG: <b>info</b> (4 assessable nodes)<br/>Hidden IGs: 10"]) --> Q3Stage

    subgraph INFO_IG ["Initial Profiling IG: info"]
        Q3Stage{"<b>application_description:q3</b><br/>Lifecycle Stage?<br/><i>c1: To be built | c2: Existing app</i>"}
    end

    Q3Stage -->|"c1: To be built<br/>(triggers new_app)"| Case7(["<b>CASE 7: New Application (SbD)</b><br/>Active IGs (2): info, new_app (design_hosting)<br/>5 Assessable Reqs | 1 Scenario<br/>Drives --design-controls checklist &amp; Go-Live Gate"])

    Q3Stage -->|"c2: Existing app<br/>(triggers existing_app)"| Q1

    subgraph EXISTING_IG ["Existing App Profiling IG: existing_app"]
        Q1{"<b>hosting:q1</b><br/>What is the delivery and<br/>hosting model of the application?"}
        Q2{"<b>hosting:q2</b><br/>Intended users &amp; network exposure?<br/><i>(depends_on: q1 in [c1, c2])</i>"}
    end

    subgraph SAAS_TRACK ["SaaS Track IG: saas_app"]
        Q3{"<b>saas_contract_compliance:q2</b><br/>Is the SaaS vendor ISO 27001<br/>or SOC 2 Type II certified?"}
    end

    %% Branch 1: Custom Software (c1)
    Q1 -->|"c1: Custom software<br/>(In-house development)"| TrigCustom["Triggers IGs:<br/>+ <b>baseline</b><br/>+ <b>custom_app</b><br/>+ <b>infra</b>"]
    TrigCustom --> Q2

    %% Branch 2: COTS Software (c2)
    Q1 -->|"c2: Bought software<br/>(COTS / Vendor package)"| TrigCOTS["Triggers IGs:<br/>+ <b>baseline</b><br/>+ <b>cots_app</b><br/>+ <b>infra</b>"]
    TrigCOTS --> Q2

    %% Branch 3: SaaS (c3)
    Q1 -->|"c3: SaaS<br/>(Third-party hosted)"| TrigSaaS["Triggers IGs:<br/>+ <b>baseline</b><br/>+ <b>saas_app</b>"]
    TrigSaaS --> Q3

    %% Exposure outcomes for Custom & COTS
    Q2 -->|"c1: Internal network /<br/>M2M systems only"| NoExtraNet["No additional IG triggered"]
    Q2 -->|"c2: Public / External users<br/>(Internet-facing)"| TrigInternet["Triggers IG:<br/>+ <b>internet_facing</b><br/>(Cloudflare WAF)"]
    Q2 -->|"c3: Internal (WFH) / Outsourced<br/>contractors (Internet-exposed)"| TrigIntExp["Triggers IG:<br/>+ <b>internal_internet_exposed</b><br/>(Azure App Proxy / VPN)"]

    %% Certification outcomes for SaaS
    Q3 -->|"c1: Yes (ISO 27001 /<br/>SOC 2 Type II certified)"| NoExtraSaaS["No additional IG triggered"]
    Q3 -->|"c2: No (Uncertified<br/>SaaS vendor)"| TrigUncert["Triggers IG:<br/>+ <b>saas_uncertified</b>"]

    %% Leaf Combinations
    TrigCustom -.-> Case1
    NoExtraNet --> Case1(["<b>CASE 1: Custom + Internal</b><br/>Active IGs (5): info, existing_app, baseline, custom_app, infra<br/>24 Reqs | 20 Risk Scenarios"])

    TrigCustom -.-> Case2
    TrigInternet --> Case2(["<b>CASE 2: Custom + Public Internet-Facing</b><br/>Active IGs (6): + internet_facing<br/>26 Reqs | 22 Risk Scenarios"])

    TrigCustom -.-> Case2b
    TrigIntExp --> Case2b(["<b>CASE 2b: Custom + Internal Internet-Exposed</b><br/>Active IGs (6): + internal_internet_exposed<br/>25 Reqs | 21 Risk Scenarios"])

    TrigCOTS -.-> Case3
    NoExtraNet --> Case3(["<b>CASE 3: COTS + Internal</b><br/>Active IGs (5): info, existing_app, baseline, cots_app, infra<br/>20 Reqs | 16 Risk Scenarios"])

    TrigCOTS -.-> Case4
    TrigInternet --> Case4(["<b>CASE 4: COTS + Public Internet-Facing</b><br/>Active IGs (6): + internet_facing<br/>22 Reqs | 18 Risk Scenarios"])

    TrigCOTS -.-> Case4b
    TrigIntExp --> Case4b(["<b>CASE 4b: COTS + Internal Internet-Exposed</b><br/>Active IGs (6): + internal_internet_exposed<br/>21 Reqs | 17 Risk Scenarios"])

    TrigSaaS -.-> Case5
    NoExtraSaaS --> Case5(["<b>CASE 5: SaaS + Certified</b><br/>Active IGs (4): info, existing_app, baseline, saas_app<br/>14 Reqs | 10 Risk Scenarios"])

    TrigSaaS -.-> Case6
    TrigUncert --> Case6(["<b>CASE 6: SaaS + Uncertified</b><br/>Active IGs (5): info, existing_app, baseline, saas_app, saas_uncertified<br/>28 Reqs | 24 Risk Scenarios"])
```

---

## 3. All 11 `implementation_groups_dependencies` Rules

| # | Source IG | Trigger Question (`question_ref_id`) | Trigger Choice | Target IG (`target_implementation_group`) |
| :---: | :--- | :--- | :--- | :--- |
| **1** | `existing_app` | `hosting:q1` | `c1` (*Custom software...*) | `custom_app` |
| **2** | `existing_app` | `hosting:q1` | `c2` (*Bought software...*) | `cots_app` |
| **3** | `existing_app` | `hosting:q1` | `c1` (*Custom software...*) | `infra` |
| **4** | `existing_app` | `hosting:q1` | `c2` (*Bought software...*) | `infra` |
| **5** | `existing_app` | `hosting:q1` | `c3` (*SaaS...*) | `saas_app` |
| **6** | `saas_app` | `saas_contract_compliance:q2` | `c2` (*No - Not certified*) | `saas_uncertified` |
| **7** | `existing_app` | `hosting:q2` | `c2` (*Public / External users — Internet-facing*) | `internet_facing` |
| **8** | `existing_app` | `hosting:q2` | `c3` (*Internal WFH / Outsourced contractors — Internet-exposed*) | `internal_internet_exposed` |
| **9** | `existing_app` | `hosting:q1` | `c1` (*Custom software...*) | `baseline` |
| **10** | `existing_app` | `hosting:q1` | `c2` (*Bought software...*) | `baseline` |
| **11** | `existing_app` | `hosting:q1` | `c3` (*SaaS...*) | `baseline` |

---

## 3.1 Respondent Assignment Questions & Delegate Form Fields (`hosting:q4`–`q9_delegate`, `q8b`–`q8b_delegate` & `saas_contract_compliance:q3`–`q3_delegate`)

Inside **`hosting`** (`urn:intuitem:risk:req_node:appsec:hosting`) and **`saas_contract_compliance`** (`urn:intuitem:risk:req_node:appsec:saas_contract_compliance`), the respondent indicates for each triggered track whether they can answer it directly or if somebody else has to. Selecting *"Somebody else has to answer this track"* dynamically displays a free-text `_delegate` field for name, email, or team:

| Question ID | Target Triggered IG | Trigger Condition (`depends_on`) | Purpose | Type & Choices |
| :---: | :--- | :--- | :--- | :--- |
| **`hosting:q4`** / `q4_delegate` | `baseline` | `hosting:q1` $\in \{c_1, c_2, c_3\}$ | Baseline IAM & RBAC readiness / delegate contact | `unique_choice` (`c1` triggers `baseline`, `c2` reveals `q4_delegate` text) |
| **`hosting:q5`** / `q5_delegate` | `custom_app` | `hosting:q1` $= c_1$ | Custom Software track readiness / delegate contact | `unique_choice` (`c1` triggers `custom_app`, `c2` reveals `q5_delegate` text) |
| **`hosting:q6`** / `q6_delegate` | `cots_app` | `hosting:q1` $= c_2$ | Bought Software (COTS) track readiness / delegate contact | `unique_choice` (`c1` triggers `cots_app`, `c2` reveals `q6_delegate` text) |
| **`hosting:q7`** / `q7_delegate` | `infra` | `hosting:q1` $\in \{c_1, c_2\}$ | Infrastructure & Hosting track readiness / delegate contact | `unique_choice` (`c1` triggers `infra`, `c2` reveals `q7_delegate` text) |
| **`hosting:q8`** / `q8_delegate` | `internet_facing` | `hosting:q2` $= c_2$ | Internet-Facing track (Cloudflare WAF, anti-DDoS, rate limiting, pentest) readiness / delegate contact | `unique_choice` (`c1` triggers `internet_facing`, `c2` reveals `q8_delegate` text) |
| **`hosting:q8b`** / `q8b_delegate` | `internal_internet_exposed` | `hosting:q2` $= c_3$ | Internal Internet-Exposed track (Azure App Proxy / Entra ID pre-auth or corporate VPN / VDI) readiness / delegate contact | `unique_choice` (`c1` triggers `internal_internet_exposed`, `c2` reveals `q8b_delegate` text) |
| **`hosting:q9`** / `q9_delegate` | `saas_app` | `hosting:q1` $= c_3$ | SaaS Application track readiness / delegate contact | `unique_choice` (`c1` triggers `saas_app`, `c2` reveals `q9_delegate` text) |
| **`saas_contract_compliance:q3`** / `q3_delegate` | `saas_uncertified` | `saas_contract_compliance:q2` $= c_2$ | Uncertified SaaS Vendor track readiness / delegate contact | `unique_choice` (`c1` triggers `saas_uncertified`, `c2` reveals `q3_delegate` text) |

---

## 4. Exhaustive Matrix of All Conditional IG Combinations & Design-Phase Profile

| Case | Example Profiles (`test_data/*.yml`) | Delivery (`q1`) | Exposure (`q2`) | Certification (`saas_contract_compliance:q2`) | Active IGs (`visible_groups`) | Scoped Assessable Reqs | Scoped Scenarios | Classification |
| :---: | :--- | :--- | :--- | :--- | :--- | :---: | :---: | :--- |
| **0** | *(Initial Audit State)* | *(Unanswered)* | *(Hidden)* | *(Hidden)* | `info` (1) | **4** | **1** | N/A |
| **1** | `app_appsec_custom_internal.yml` / `app_manual_custom_internal.yml` | `c1` (Custom) | `c1` (Internal/M2M) | *(Hidden)* | `info`, `existing_app`, `baseline`, `custom_app`, `infra` (5) | **24** | **20** | `Internal` |
| **2** | `app_appsec_custom_internet.yml` / `app_manual_custom_internet.yml` | `c1` (Custom) | `c2` (Public Internet) | *(Hidden)* | `info`, `existing_app`, `baseline`, `custom_app`, `infra`, `internet_facing` (6) | **26** | **22** | `Secret` |
| **2b** | *(Custom + Remote/WFH or Contractors)* | `c1` (Custom) | `c3` (Internal Internet-Exposed) | *(Hidden)* | `info`, `existing_app`, `baseline`, `custom_app`, `infra`, `internal_internet_exposed` (6) | **25** | **21** | Any |
| **3** | `app_appsec_cots_internal.yml` / `app_manual_cots_internal.yml` | `c2` (COTS) | `c1` (Internal/M2M) | *(Hidden)* | `info`, `existing_app`, `baseline`, `cots_app`, `infra` (5) | **20** | **16** | `Confidential` |
| **4** | `app_appsec_cots_internet.yml` / `app_manual_cots_internet.yml` | `c2` (COTS) | `c2` (Public Internet) | *(Hidden)* | `info`, `existing_app`, `baseline`, `cots_app`, `infra`, `internet_facing` (6) | **22** | **18** | `Confidential` |
| **4b** | *(COTS + Remote/WFH or Contractors)* | `c2` (COTS) | `c3` (Internal Internet-Exposed) | *(Hidden)* | `info`, `existing_app`, `baseline`, `cots_app`, `infra`, `internal_internet_exposed` (6) | **21** | **17** | Any |
| **5** | `app_appsec_saas_certified.yml` / `app_manual_saas_certified.yml` | `c3` (SaaS) | *(Hidden)* | `c1` (Yes) | `info`, `existing_app`, `baseline`, `saas_app` (4) | **14** | **10** | `Confidential` |
| **6** | `app_appsec_saas_uncertified.yml` / `app_manual_saas_uncertified.yml` | `c3` (SaaS) | *(Hidden)* | `c2` (No) | `info`, `existing_app`, `baseline`, `saas_app`, `saas_uncertified` (5) | **28** | **24** | `Secret` |
| **7** | `app_appsec_new_design.yml` (`To be built`) | `design_hosting:q1` | `design_hosting:q2` (`c1`/`c2`/`c3`) | `design_hosting:q3` | `info`, `new_app` (2) *(checklist targets inferred operational tracks)* | **5** *(profiling only)* | **1** *(+ `deprecated` control scenarios)* | `Confidential` |

---

## 5. Intra-Node Question Dependencies (`depends_on`) Coverage (16 Nodes)

In addition to framework-level IG dependencies, `YML/appsec.yml` contains **16 requirement nodes with intra-node conditional questions (`depends_on`)**:
- **Profiling & Contact Nodes (5)**: `application_description` (`q1_other`), `stakeholder_identification` (`q1_name`, `q2_name`, `q3_name`), `data_classification` (`q4` GDPR volume), `design_hosting` (`q2`, `q3`), `hosting` (`q2`, `q4`–`q9`, `q8b`, `q4_delegate`–`q9_delegate`, `q8b_delegate`).
- **Security & Operational Control Nodes (11)**:
  - `authentication_and_mfa`: `q2`, `q3` unlocked when `q1` is Hybrid (`c2`) or Direct (`c3`).
  - `access_control_and_rbac`: `q3` (periodic recertifications) unlocked when `q1` = Yes (`c1`).
  - `file_upload_security`: `q2`, `q3` unlocked when `q1` = Yes (`c2`).
  - `data_exchange`: `q2` (DPA/DTA) unlocked when `q1` = Yes (`c2`).
  - `non_prod_data`: `q2`, `q3` unlocked when `q1` = Yes (`c2`).
  - `data_destruction`: `q2` unlocked when `q1` = Yes (`c1`).
  - `backup_and_disaster_recovery`: `q2` (annual DR drills) unlocked when `q1` = Yes (`c1`) or Planned (`c_planned`).
  - `os_patching`: `q2` (manual schedule) unlocked when `q1` = No (`c2`).
  - `cots_deployment_hardening`: `q3` (patch SLA) unlocked when `q2` = Yes (`c1` — actively supported, not EOL).
  - `saas_contract_compliance`: `q3`, `q3_delegate` unlocked when `q2` = No (`c2` — uncertified SaaS).
  - `saas_pci_dss`: `q2`, `q3` unlocked when `q1` = Yes (`c2` — in PCI DSS scope).

---

## 6. Requirement Node Applicability Matrix Across All Cases (51 Assessable Nodes)

| # | Requirement `ref_id` | Implementation Group(s) | Case 1 (Custom+Int) | Case 2 (Custom+Pub) | Case 2b (Custom+IntExp) | Case 3 (COTS+Int) | Case 4 (COTS+Pub) | Case 4b (COTS+IntExp) | Case 5 (SaaS+Cert) | Case 6 (SaaS+Uncert) | Case 7 (New App) |
| :---: | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| 1 | `application_description` | `info` | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ |
| 2 | `stakeholder_identification` | `info` | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ |
| 3 | `data_classification` | `info` | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ |
| 4 | `availability_classification` | `info` | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ |
| 5 | `design_hosting` | `new_app` | — | — | — | — | — | — | — | — | $\checkmark$ |
| 6 | `hosting` | `existing_app` | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | — |
| 7 | `authentication_and_mfa` | `baseline` | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | — |
| 8 | `access_control_and_rbac` | `baseline` | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | — |
| 9 | `session_management` | `custom_app` | $\checkmark$ | $\checkmark$ | $\checkmark$ | — | — | — | — | — | — |
| 10 | `owasp_top_10_defenses` | `custom_app` | $\checkmark$ | $\checkmark$ | $\checkmark$ | — | — | — | — | — | — |
| 11 | `file_upload_security` | `custom_app` | $\checkmark$ | $\checkmark$ | $\checkmark$ | — | — | — | — | — | — |
| 12 | `secrets_management` | `infra` | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | — | — | — |
| 13 | `data_in_transit` | `infra` | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | — | — | — |
| 14 | `data_at_rest` | `infra` | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | — | — | — |
| 15 | `automated_security_testing` | `custom_app` | $\checkmark$ | $\checkmark$ | $\checkmark$ | — | — | — | — | — | — |
| 16 | `supply_chain_and_dependencies` | `custom_app` | $\checkmark$ | $\checkmark$ | $\checkmark$ | — | — | — | — | — | — |
| 17 | `code_review_and_ci_cd_integrity` | `custom_app` | $\checkmark$ | $\checkmark$ | $\checkmark$ | — | — | — | — | — | — |
| 18 | `vendor_secure_development` | `cots_app` | — | — | — | $\checkmark$ | $\checkmark$ | $\checkmark$ | — | — | — |
| 19 | `api_security_and_rate_limiting` | `internet_facing` | — | $\checkmark$ | — | — | $\checkmark$ | — | — | — | — |
| 20 | `internal_remote_access_proxy_vpn` | `internal_internet_exposed` | — | — | $\checkmark$ | — | — | $\checkmark$ | — | — | — |
| 21 | `data_exchange` | `custom_app`, `cots_app` | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | — | — | — |
| 22 | `non_prod_data` | `custom_app`, `cots_app` | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | — | — | — |
| 23 | `data_destruction` | `custom_app`, `cots_app` | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | — | — | — |
| 24 | `security_event_logging` | `infra` | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | — | — | — |
| 25 | `centralized_monitoring_and_alerting` | `infra` | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | — | — | — |
| 26 | `penetration_testing_and_vulnerability_management` | `internet_facing` | — | $\checkmark$ | — | — | $\checkmark$ | — | — | — | — |
| 27 | `backup_and_disaster_recovery` | `infra` | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | — | — | — |
| 28 | `os_patching` | `infra` | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | — | — | — |
| 29 | `cots_deployment_hardening` | `cots_app` | — | — | — | $\checkmark$ | $\checkmark$ | $\checkmark$ | — | — | — |
| 30 | `software_patchability_and_obsolescence` | `custom_app`, `cots_app` | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | — | — | — |
| 31 | `saas_contract_compliance` | `saas_app` | — | — | — | — | — | — | $\checkmark$ | $\checkmark$ | — |
| 32 | `saas_governance_and_policy` | `saas_uncertified` | — | — | — | — | — | — | — | $\checkmark$ | — |
| 33 | `saas_confidentiality_and_data_protection` | `saas_app` | — | — | — | — | — | — | $\checkmark$ | $\checkmark$ | — |
| 34 | `saas_security_awareness` | `saas_uncertified` | — | — | — | — | — | — | — | $\checkmark$ | — |
| 35 | `saas_iam` | `saas_app` | — | — | — | — | — | — | $\checkmark$ | $\checkmark$ | — |
| 36 | `saas_entitlements_and_privileges` | `saas_uncertified` | — | — | — | — | — | — | — | $\checkmark$ | — |
| 37 | `saas_logging_and_incidents` | `saas_uncertified` | — | — | — | — | — | — | — | $\checkmark$ | — |
| 38 | `saas_workstation_security` | `saas_uncertified` | — | — | — | — | — | — | — | $\checkmark$ | — |
| 39 | `saas_mobile_security` | `saas_uncertified` | — | — | — | — | — | — | — | $\checkmark$ | — |
| 40 | `saas_network_security` | `saas_uncertified` | — | — | — | — | — | — | — | $\checkmark$ | — |
| 41 | `saas_environment_isolation` | `saas_uncertified` | — | — | — | — | — | — | — | $\checkmark$ | — |
| 42 | `saas_secure_development` | `saas_uncertified` | — | — | — | — | — | — | — | $\checkmark$ | — |
| 43 | `saas_web_app_security` | `saas_uncertified` | — | — | — | — | — | — | — | $\checkmark$ | — |
| 44 | `saas_vulnerability_remediation_sla` | `saas_uncertified` | — | — | — | — | — | — | — | $\checkmark$ | — |
| 45 | `saas_data_hosting_and_residency` | `saas_app` | — | — | — | — | — | — | $\checkmark$ | $\checkmark$ | — |
| 46 | `saas_physical_security` | `saas_uncertified` | — | — | — | — | — | — | — | $\checkmark$ | — |
| 47 | `saas_backup_and_business_continuity` | `saas_uncertified` | — | — | — | — | — | — | — | $\checkmark$ | — |
| 48 | `saas_subcontractor_management` | `saas_uncertified` | — | — | — | — | — | — | — | $\checkmark$ | — |
| 49 | `saas_audit_and_compliance` | `saas_app` | — | — | — | — | — | — | $\checkmark$ | $\checkmark$ | — |
| 50 | `saas_pci_dss` | `saas_app` | — | — | — | — | — | — | $\checkmark$ | $\checkmark$ | — |
| 51 | `saas_non_conformity_remediation` | `saas_app` | — | — | — | — | — | — | $\checkmark$ | $\checkmark$ | — |
| | **Total Active Assessable Nodes** | | **24** | **26** | **25** | **20** | **22** | **21** | **14** | **28** | **5** |
