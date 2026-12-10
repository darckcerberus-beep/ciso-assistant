# Conditional Implementation Group (IG) Graph & Application Example Suite — Self-Contained AppSec Framework

This document details the complete conditional Implementation Group (IG) state machine, intra-node question dependencies (`depends_on`), requirement scoping, risk scenario scoping, and Design-Phase lifecycle split for **`YML/appsec.yml`** (**Application Security Assessment Framework [AppSec], v66**).

> [!NOTE]
> **Self-Contained Unified Framework**: `YML/appsec.yml` is the single self-contained AppSec library (legacy split files `YML/appsec_manual.yml` and `YML/appsec_objects.yml` have been consolidated and removed). It defines **62 requirement nodes** (**49 assessable nodes**), **118 questions**, **10 Implementation Groups**, **10 `implementation_groups_dependencies` rules**, **45 risk scenarios**, **27 reference controls**, **9 threats**, and **19 vulnerabilities**.
> - **Lifecycle Stage (`application_description:q3`)**:
>   - `c1` (`To be built`) → triggers **`new_app`** (`design_hosting` only: planned delivery model, network exposure, and SaaS certification). **Skips operational "what is in place" questions, `hosting:q4`–`q9` ("who can answer") delegation questions, and `baseline_splash`**; operational tracks are suppressed from `pending_dependencies` and instead used by `--design-controls` to provision a `to_do` control checklist. See [Design-Phase Controls Guide](design_phase_controls_guide.md).
>   - `c2` (`Existing app`) → triggers **`existing_app`** (`hosting` with `q1`–`q2`, `q4`–`q9`, `_delegate` fields, and `baseline_splash`).
> - **Profiling Questions (`hosting:q1`–`q2`)**: Determine the delivery model and network exposure without directly activating implementation groups.
> - **Dynamic Track Assignment Questions (`hosting:q4`–`q9` in Chapter 1, `saas_contract_compliance:q3` in Chapter 10)**: Unlocked via intra-node `depends_on`.
>   - If respondent selects `c1` (*"I can answer this track"*): CISO Assistant triggers the Implementation Group dynamically via `select_implementation_groups: ["<track>"]`. The track is active and omitted from `pending_dependencies`.
>   - If respondent selects `c2` (*"Somebody else has to answer this track"*): `select_implementation_groups` is absent. Dedicated text field (`_delegate`) appears dynamically so the respondent can designate who can answer (name, email, or team). The track remains pending in the orchestrator under `pending_dependencies`, enriched with the delegate contact information for dispatching via `--assign-groups` / Menu Option 14 / Web UI.

---

## 1. Implementation Groups Overview (10 Total)

| IG `ref_id` | IG Name | `default_selected` | Activation Mode | Assessable Nodes |
| :--- | :--- | :---: | :--- | :---: |
| `info` | **Application information & Governance** | `true` | Always active initially (`always_selectable_groups`) | **3** |
| `new_app` | **New Application Profiling (To Be Built)** | `false` | Triggered by `application_description:q3` $= c_1$ (*To be built*) | **1** (`design_hosting`) |
| `existing_app` | **Existing Application Profiling & Track Assignment** | `false` | Triggered by `application_description:q3` $= c_2$ (*Existing app*) | **1** (`hosting`) |
| `baseline` | **Application Security Baseline** | `false` | Triggered by `hosting:q1` $\in \{c_1, c_2, c_3\}$ (Existing app) | **2** |
| `custom_app` | **Custom Software Track (In-house Development)** | `false` | Triggered by `hosting:q1` $= c_1$ (Existing app) | **10** *(6 exclusive + 4 shared with `cots_app`)* |
| `cots_app` | **Bought Software Track (COTS / Vendor Package)** | `false` | Triggered by `hosting:q1` $= c_2$ (Existing app) | **6** *(2 exclusive + 4 shared with `custom_app`)* |
| `infra` | **Infrastructure & Hosting Security Track** | `false` | Triggered by `hosting:q1` $\in \{c_1, c_2\}$ (Existing app) | **7** |
| `internet_facing` | **Internet-Facing Application Track** | `false` | Triggered by `hosting:q2` $= c_2$ (Existing self-hosted app) | **2** |
| `saas_app` | **SaaS Application Track** | `false` | Triggered by `hosting:q1` $= c_3$ (Existing app) | **7** |
| `saas_uncertified` | **Uncertified SaaS Vendor Track (Detailed Security Assessment)** | `false` | Triggered by `saas_contract_compliance:q2` $= c_2$ (in `saas_app`) | **14** |

> [!NOTE]
> Four requirement nodes (`data_exchange`, `non_prod_data`, `data_destruction`, and `software_patchability_and_obsolescence`) belong to both `custom_app` and `cots_app`. Total distinct assessable requirement nodes across all 10 Implementation Groups: $3 + 1 + 1 + 2 + 6 + 2 + 4 + 7 + 2 + 7 + 14 = \mathbf{49}$ (45 security requirement nodes + 4 profiling nodes: `application_description`, `data_classification`, `design_hosting`, `hosting`).

---

## 2. Conditional IG Decision & Dependency Graph

Framework-level `implementation_groups_dependencies` rules originate from **`hosting`** (`urn:intuitem:risk:req_node:appsec:hosting`) inside the initial **`info`** Implementation Group, and from **`saas_contract_compliance`** (`urn:intuitem:risk:req_node:appsec:saas_contract_compliance`) in the **`saas_app`** Implementation Group:

```mermaid
flowchart TD
    Start(["Audit Initialized<br/>Active IG: <b>info</b> (4 nodes)<br/>Hidden IGs: 7"]) --> Q3Stage

    subgraph INFO_IG ["Initial Profiling IG: info"]
        Q3Stage{"<b>application_description:q3</b><br/>Lifecycle Stage?<br/><i>c1: To be built (Design-Phase) | c2: Existing app</i>"}
        Q1{"<b>hosting:q1</b><br/>What is the delivery and<br/>hosting model of the application?"}
        Q2{"<b>hosting:q2</b><br/>What is the network exposure?<br/><i>(depends_on: q1 in [c1, c2])</i>"}
        Q3Stage --> Q1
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
    Q2 -->|"c1: Internal / Restricted<br/>Network only"| NoExtraNet["No additional IG triggered"]
    Q2 -->|"c2: Internet-facing<br/>(Public Web / Mobile API)"| TrigInternet["Triggers IG:<br/>+ <b>internet_facing</b>"]

    %% Certification outcomes for SaaS
    Q3 -->|"c1: Yes (ISO 27001 /<br/>SOC 2 Type II certified)"| NoExtraSaaS["No additional IG triggered"]
    Q3 -->|"c2: No (Uncertified<br/>SaaS vendor)"| TrigUncert["Triggers IG:<br/>+ <b>saas_uncertified</b>"]

    %% 6 Leaf Combinations
    TrigCustom -.-> Case1
    NoExtraNet --> Case1(["<b>CASE 1: Custom + Internal</b><br/>Active IGs (4): info, baseline, custom_app, infra<br/>Hidden IGs (4): cots_app, internet_facing, saas_app, saas_uncertified<br/>23 Requirements | 20 Risk Scenarios"])

    TrigCustom -.-> Case2
    TrigInternet --> Case2(["<b>CASE 2: Custom + Internet-Facing</b><br/>Active IGs (5): info, baseline, custom_app, infra, internet_facing<br/>Hidden IGs (3): cots_app, saas_app, saas_uncertified<br/>25 Requirements | 22 Risk Scenarios"])

    TrigCOTS -.-> Case3
    NoExtraNet --> Case3(["<b>CASE 3: COTS + Internal</b><br/>Active IGs (4): info, baseline, cots_app, infra<br/>Hidden IGs (4): custom_app, internet_facing, saas_app, saas_uncertified<br/>19 Requirements | 16 Risk Scenarios"])

    TrigCOTS -.-> Case4
    TrigInternet --> Case4(["<b>CASE 4: COTS + Internet-Facing</b><br/>Active IGs (5): info, baseline, cots_app, infra, internet_facing<br/>Hidden IGs (3): custom_app, saas_app, saas_uncertified<br/>21 Requirements | 18 Risk Scenarios"])

    TrigSaaS -.-> Case5
    NoExtraSaaS --> Case5(["<b>CASE 5: SaaS + Certified</b><br/>Active IGs (3): info, baseline, saas_app<br/>Hidden IGs (5): custom_app, cots_app, infra, internet_facing, saas_uncertified<br/>13 Requirements | 10 Risk Scenarios"])

    TrigSaaS -.-> Case6
    TrigUncert --> Case6(["<b>CASE 6: SaaS + Uncertified</b><br/>Active IGs (4): info, baseline, saas_app, saas_uncertified<br/>Hidden IGs (4): custom_app, cots_app, infra, internet_facing<br/>27 Requirements | 24 Risk Scenarios"])
```

---

## 3. All 10 `implementation_groups_dependencies` Rules

| # | Source IG | Trigger Question (`question_ref_id`) | Trigger Choice | Target IG (`target_implementation_group`) |
| :---: | :--- | :--- | :--- | :--- |
| **1** | `info` | `hosting:q1` | `c1` (*Custom software...*) | `custom_app` |
| **2** | `info` | `hosting:q1` | `c2` (*Bought software...*) | `cots_app` |
| **3** | `info` | `hosting:q1` | `c1` (*Custom software...*) | `infra` |
| **4** | `info` | `hosting:q1` | `c2` (*Bought software...*) | `infra` |
| **5** | `info` | `hosting:q1` | `c3` (*SaaS...*) | `saas_app` |
| **6** | `saas_app` | `saas_contract_compliance:q2` | `c2` (*No - Not certified*) | `saas_uncertified` |
| **7** | `info` | `hosting:q2` | `c2` (*Internet-facing...*) | `internet_facing` |
| **8** | `info` | `hosting:q1` | `c1` (*Custom software...*) | `baseline` |
| **9** | `info` | `hosting:q1` | `c2` (*Bought software...*) | `baseline` |
| **10** | `info` | `hosting:q1` | `c3` (*SaaS...*) | `baseline` |

---

## 3.1 Respondent Assignment Questions & Delegate Form Fields (`hosting:q4`–`q9_delegate` & `saas_contract_compliance:q3`–`q3_delegate`)

Inside **`hosting`** (`urn:intuitem:risk:req_node:appsec:hosting`) and **`saas_contract_compliance`** (`urn:intuitem:risk:req_node:appsec:saas_contract_compliance`), the respondent indicates for each triggered track whether they can answer it directly or if somebody else has to. Selecting *"Somebody else has to answer this track"* dynamically displays a free-text `_delegate` field for name, email, or team:

| Question ID | Target Triggered IG | Trigger Condition (`depends_on`) | Purpose | Type & Choices |
| :---: | :--- | :--- | :--- | :--- |
| **`hosting:q4`** / `q4_delegate` | `baseline` | `hosting:q1` $\in \{c_1, c_2, c_3\}$ | Baseline IAM & RBAC readiness / delegate contact | `unique_choice` (`c1` triggers `baseline`, `c2` reveals `q4_delegate` text) |
| **`hosting:q5`** / `q5_delegate` | `custom_app` | `hosting:q1` $= c_1$ | Custom Software track readiness / delegate contact | `unique_choice` (`c1` triggers `custom_app`, `c2` reveals `q5_delegate` text) |
| **`hosting:q6`** / `q6_delegate` | `cots_app` | `hosting:q1` $= c_2$ | Bought Software (COTS) track readiness / delegate contact | `unique_choice` (`c1` triggers `cots_app`, `c2` reveals `q6_delegate` text) |
| **`hosting:q7`** / `q7_delegate` | `infra` | `hosting:q1` $\in \{c_1, c_2\}$ | Infrastructure & Hosting track readiness / delegate contact | `unique_choice` (`c1` triggers `infra`, `c2` reveals `q7_delegate` text) |
| **`hosting:q8`** / `q8_delegate` | `internet_facing` | `hosting:q2` $= c_2$ | Internet-Facing track readiness / delegate contact | `unique_choice` (`c1` triggers `internet_facing`, `c2` reveals `q8_delegate` text) |
| **`hosting:q9`** / `q9_delegate` | `saas_app` | `hosting:q1` $= c_3$ | SaaS Application track readiness / delegate contact | `unique_choice` (`c1` triggers `saas_app`, `c2` reveals `q9_delegate` text) |
| **`saas_contract_compliance:q3`** / `q3_delegate` | `saas_uncertified` | `saas_contract_compliance:q2` $= c_2$ | Uncertified SaaS Vendor track readiness / delegate contact | `unique_choice` (`c1` triggers `saas_uncertified`, `c2` reveals `q3_delegate` text) |

---

## 4. Exhaustive Matrix of the 6 Conditional IG Combinations & Design-Phase Profile

| Case | Example Profiles (`test_data/*.yml`) | Delivery (`hosting:q1`) | Exposure (`hosting:q2`) | Certification (`saas_contract_compliance:q2`) | Active IGs (`visible_groups`) | Hidden IGs (`hidden_groups`) | Scoped Reqs | Scoped Scenarios | Classification |
| :---: | :--- | :--- | :--- | :--- | :--- | :--- | :---: | :---: | :--- |
| **0** | *(Initial Audit State)* | *(Unanswered)* | *(Hidden)* | *(Hidden)* | `info` (1) | `baseline`, `custom_app`, `cots_app`, `infra`, `saas_app`, `saas_uncertified`, `internet_facing` (7) | **4** | **1** | N/A |
| **1** | `app_appsec_custom_internal.yml` / `app_manual_custom_internal.yml` | `c1` (Custom) | `c1` (Internal) | *(Hidden)* | `info`, `baseline`, `custom_app`, `infra` (4) | `cots_app`, `internet_facing`, `saas_app`, `saas_uncertified` (4) | **23** | **20** | `Internal` |
| **1-SbD** | `app_appsec_new_design.yml` (`To be built`) | `c1` (Custom) | `c1` (Internal) | *(Hidden)* | `info`, `baseline`, `custom_app`, `infra` (4) | `cots_app`, `internet_facing`, `saas_app`, `saas_uncertified` (4) | **23** | **20** *(Design checklist + `deprecated` risk tracking)* | `Confidential` |
| **2** | `app_appsec_custom_internet.yml` / `app_manual_custom_internet.yml` | `c1` (Custom) | `c2` (Internet) | *(Hidden)* | `info`, `baseline`, `custom_app`, `infra`, `internet_facing` (5) | `cots_app`, `saas_app`, `saas_uncertified` (3) | **25** | **22** | `Secret` |
| **3** | `app_appsec_cots_internal.yml` / `app_manual_cots_internal.yml` | `c2` (COTS) | `c1` (Internal) | *(Hidden)* | `info`, `baseline`, `cots_app`, `infra` (4) | `custom_app`, `internet_facing`, `saas_app`, `saas_uncertified` (4) | **19** | **16** | `Confidential` |
| **4** | `app_appsec_cots_internet.yml` / `app_manual_cots_internet.yml` | `c2` (COTS) | `c2` (Internet) | *(Hidden)* | `info`, `baseline`, `cots_app`, `infra`, `internet_facing` (5) | `custom_app`, `saas_app`, `saas_uncertified` (3) | **21** | **18** | `Confidential` |
| **5** | `app_appsec_saas_certified.yml` / `app_manual_saas_certified.yml` | `c3` (SaaS) | *(Hidden)* | `c1` (Yes) | `info`, `baseline`, `saas_app` (3) | `custom_app`, `cots_app`, `infra`, `internet_facing`, `saas_uncertified` (5) | **13** | **10** | `Confidential` |
| **6** | `app_appsec_saas_uncertified.yml` / `app_manual_saas_uncertified.yml` | `c3` (SaaS) | *(Hidden)* | `c2` (No) | `info`, `baseline`, `saas_app`, `saas_uncertified` (4) | `custom_app`, `cots_app`, `infra`, `internet_facing` (4) | **27** | **24** | `Secret` |

---

## 5. Intra-Node Question Dependencies (`depends_on`) Coverage (15 Nodes)

In addition to framework-level IG dependencies, `YML/appsec.yml` contains **15 requirement nodes with intra-node conditional questions (`depends_on`)**:
- **Profiling & Contact Nodes (4)**: `application_description` (`q1_other`), `stakeholder_identification` (`q1_name`, `q2_name`, `q3_name`), `data_classification` (`q4` GDPR volume), `hosting` (`q2`, `q4`–`q9`, `q4_delegate`–`q9_delegate`).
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

## 6. Requirement Node Applicability Matrix Across All 6 Cases (48 Assessable Nodes)

| # | Requirement `ref_id` | Implementation Group(s) | Case 1 (Custom+Int) | Case 2 (Custom+Ext) | Case 3 (COTS+Int) | Case 4 (COTS+Ext) | Case 5 (SaaS+Cert) | Case 6 (SaaS+Uncert) |
| :---: | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| 1 | `application_description` | `info` | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ |
| 2 | `stakeholder_identification` | `info` | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ |
| 3 | `data_classification` | `info` | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ |
| 4 | `hosting` | `info` | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ |
| 5 | `authentication_and_mfa` | `baseline` | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ |
| 6 | `access_control_and_rbac` | `baseline` | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ |
| 7 | `session_management` | `custom_app` | $\checkmark$ | $\checkmark$ | — | — | — | — |
| 8 | `owasp_top_10_defenses` | `custom_app` | $\checkmark$ | $\checkmark$ | — | — | — | — |
| 9 | `file_upload_security` | `custom_app` | $\checkmark$ | $\checkmark$ | — | — | — | — |
| 10 | `secrets_management` | `infra` | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | — | — |
| 11 | `data_in_transit` | `infra` | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | — | — |
| 12 | `data_at_rest` | `infra` | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | — | — |
| 13 | `automated_security_testing` | `custom_app` | $\checkmark$ | $\checkmark$ | — | — | — | — |
| 14 | `supply_chain_and_dependencies` | `custom_app` | $\checkmark$ | $\checkmark$ | — | — | — | — |
| 15 | `code_review_and_ci_cd_integrity` | `custom_app` | $\checkmark$ | $\checkmark$ | — | — | — | — |
| 16 | `vendor_secure_development` | `cots_app` | — | — | $\checkmark$ | $\checkmark$ | — | — |
| 17 | `api_security_and_rate_limiting` | `internet_facing` | — | $\checkmark$ | — | $\checkmark$ | — | — |
| 18 | `data_exchange` | `custom_app`, `cots_app` | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | — | — |
| 19 | `non_prod_data` | `custom_app`, `cots_app` | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | — | — |
| 20 | `data_destruction` | `custom_app`, `cots_app` | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | — | — |
| 21 | `security_event_logging` | `infra` | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | — | — |
| 22 | `centralized_monitoring_and_alerting` | `infra` | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | — | — |
| 23 | `penetration_testing_and_vulnerability_management` | `internet_facing` | — | $\checkmark$ | — | $\checkmark$ | — | — |
| 24 | `backup_and_disaster_recovery` | `infra` | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | — | — |
| 25 | `os_patching` | `infra` | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | — | — |
| 26 | `cots_deployment_hardening` | `cots_app` | — | — | $\checkmark$ | $\checkmark$ | — | — |
| 27 | `software_patchability_and_obsolescence` | `custom_app`, `cots_app` | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | — | — |
| 28 | `saas_contract_compliance` | `saas_app` | — | — | — | — | $\checkmark$ | $\checkmark$ |
| 29 | `saas_governance_and_policy` | `saas_uncertified` | — | — | — | — | — | $\checkmark$ |
| 30 | `saas_confidentiality_and_data_protection` | `saas_app` | — | — | — | — | $\checkmark$ | $\checkmark$ |
| 31 | `saas_security_awareness` | `saas_uncertified` | — | — | — | — | — | $\checkmark$ |
| 32 | `saas_iam` | `saas_app` | — | — | — | — | $\checkmark$ | $\checkmark$ |
| 33 | `saas_entitlements_and_privileges` | `saas_uncertified` | — | — | — | — | — | $\checkmark$ |
| 34 | `saas_logging_and_incidents` | `saas_uncertified` | — | — | — | — | — | $\checkmark$ |
| 35 | `saas_workstation_security` | `saas_uncertified` | — | — | — | — | — | $\checkmark$ |
| 36 | `saas_mobile_security` | `saas_uncertified` | — | — | — | — | — | $\checkmark$ |
| 37 | `saas_network_security` | `saas_uncertified` | — | — | — | — | — | $\checkmark$ |
| 38 | `saas_environment_isolation` | `saas_uncertified` | — | — | — | — | — | $\checkmark$ |
| 39 | `saas_secure_development` | `saas_uncertified` | — | — | — | — | — | $\checkmark$ |
| 40 | `saas_web_app_security` | `saas_uncertified` | — | — | — | — | — | $\checkmark$ |
| 41 | `saas_vulnerability_remediation_sla` | `saas_uncertified` | — | — | — | — | — | $\checkmark$ |
| 42 | `saas_data_hosting_and_residency` | `saas_app` | — | — | — | — | $\checkmark$ | $\checkmark$ |
| 43 | `saas_physical_security` | `saas_uncertified` | — | — | — | — | — | $\checkmark$ |
| 44 | `saas_backup_and_business_continuity` | `saas_uncertified` | — | — | — | — | — | $\checkmark$ |
| 45 | `saas_subcontractor_management` | `saas_uncertified` | — | — | — | — | — | $\checkmark$ |
| 46 | `saas_audit_and_compliance` | `saas_app` | — | — | — | — | $\checkmark$ | $\checkmark$ |
| 47 | `saas_pci_dss` | `saas_app` | — | — | — | — | $\checkmark$ | $\checkmark$ |
| 48 | `saas_non_conformity_remediation` | `saas_app` | — | — | — | — | $\checkmark$ | $\checkmark$ |
| | **Total Active Assessable Nodes** | | **23** | **25** | **19** | **21** | **13** | **27** |
