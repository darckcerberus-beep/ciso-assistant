# Application Security Assessment (`YML/appsec.yml` v72) — Questions & Applicability Cases

> **Purpose**: Complete catalog of all **121 questions** across **51 assessable requirement nodes** defined in [`YML/appsec.yml`](../YML/appsec.yml) (v72), including `availability_classification` for availability-driven risk scenarios, the `new_app` (`design_hosting`, no operational or delegation questions) vs. `existing_app` (`hosting`) lifecycle split, and the 3-way network exposure tracks (`internet_facing` Cloudflare WAF & `internal_internet_exposed` Azure App Proxy / VPN).
> **Related Guides**: [Policy & Applicability Matrix](appsec_policy_applicability_matrix.md) | [Conditional IG Graph](appsec_manual_conditional_ig_graph.md) | [Design-Phase Controls Guide](design_phase_controls_guide.md) | [Data Classification Policy](data_classification_policy_guide.md)

## Table of Contents
- [1. Situations & Cases Definitions](#1-situations--cases-definitions)
- [2. Quick Reference Matrix (All 121 Questions)](#2-quick-reference-matrix)
- [3. Detailed Questions by Chapter](#3-detailed-questions-by-chapter)
  - [Application Information & Governance](#info)
  - [Identity, Authentication & Access Control](#iam_chapter)
  - [Application Vulnerability Defense & Code Hygiene](#app_defenses_chapter)
  - [Cryptography & Secrets Management](#crypto_chapter)
  - [Secure SDLC & DevSecOps Automation](#sdlc_chapter)
  - [API Security & Edge Protections](#api_chapter)
  - [Data Protection & Lifecycle Governance](#data_lifecycle_chapter)
  - [Security Logging & Monitoring](#logging_chapter)
  - [Penetration Testing & Resilience](#resilience_chapter)
  - [SaaS Requirements & Vendor Security Exhibit](#saas_chapter)

---

## 1. Situations & Cases Definitions

| Case ID | Situation / Case Name | Scope Description | Active IGs |
| :--- | :--- | :--- | :--- |
| **Case 1** | *Existing — In-House Custom Software (Internal / M2M)* | Internally developed software deployed on internal/restricted network only | `info`, `existing_app`, `baseline`, `custom_app`, `infra` |
| **Case 2** | *Existing — In-House Custom Software (Public Internet-Facing)* | Internally developed software exposed to public/external users over the Internet (Cloudflare WAF) | `info`, `existing_app`, `baseline`, `custom_app`, `infra`, `internet_facing` |
| **Case 2b** | *Existing — In-House Custom Software (Internal Internet-Exposed)* | Internally developed software accessed over the Internet by internal (incl. WFH) users and/or outsourced contractors (Azure App Proxy / VPN / VDI) | `info`, `existing_app`, `baseline`, `custom_app`, `infra`, `internal_internet_exposed` |
| **Case 3** | *Existing — COTS Software (Self-Hosted, Internal / M2M)* | Commercial off-the-shelf software deployed internally on restricted network only | `info`, `existing_app`, `baseline`, `cots_app`, `infra` |
| **Case 4** | *Existing — COTS Software (Self-Hosted, Public Internet-Facing)* | Commercial off-the-shelf software exposed to public/external users over the Internet (Cloudflare WAF) | `info`, `existing_app`, `baseline`, `cots_app`, `infra`, `internet_facing` |
| **Case 4b** | *Existing — COTS Software (Self-Hosted, Internal Internet-Exposed)* | Commercial off-the-shelf software accessed over the Internet by internal (incl. WFH) users and/or outsourced contractors (Azure App Proxy / VPN / VDI) | `info`, `existing_app`, `baseline`, `cots_app`, `infra`, `internal_internet_exposed` |
| **Case 5** | *Existing — SaaS (Certified Vendor)* | Third-party SaaS whose vendor holds ISO/IEC 27001 or SOC 2 Type II | `info`, `existing_app`, `baseline`, `saas_app` |
| **Case 6** | *Existing — SaaS (Uncertified Vendor)* | Third-party SaaS without ISO/IEC 27001 or SOC 2 Type II certification | `info`, `existing_app`, `baseline`, `saas_app`, `saas_uncertified` |
| **Case 7** | *New Application (`To be built`)* | Streamlined Chapter 1 profiling only (`design_hosting`: no operational or delegation questions); drives pre-prioritized `to_do` control checklist via `--design-controls` and Go-Live promotion via `--promote-to-production` | `info`, `new_app` |

---

## 2. Quick Reference Matrix

| # | Chapter | Requirement Node | Q ID | Type | Implementation Group(s) | Conditional (`depends_on`) | Question Summary |
| :-: | :--- | :--- | :-: | :--- | :--- | :--- | :--- |
| 1 | Application Information & Governance | `application_description` | `q3` | `unique_choice` | `info` | — | What is the current lifecycle stage of the application? |
| 2 | Application Information & Governance | `application_description` | `q1` | `unique_choice` | `info` | — | What is the primary functional domain and business purpose of the application? |
| 3 | Application Information & Governance | `application_description` | `q1_other` | `text` | `info` | `application_description:q1` in `c6` | Please specify the primary functional domain and business purpose of the application: |
| 4 | Application Information & Governance | `stakeholder_identification` | `q1` | `unique_choice` | `info` | — | Is there a designated business contact? (Designated business owner or product sponsor accountable for business proces... |
| 5 | Application Information & Governance | `stakeholder_identification` | `q1_name` | `text` | `info` | `stakeholder_identification:q1` in `c1` | Designated business contact (name and/or email address): |
| 6 | Application Information & Governance | `stakeholder_identification` | `q2` | `unique_choice` | `info` | — | Is there a designated IT contact? (Technical lead or engineer responsible for maintenance, infrastructure, deployment... |
| 7 | Application Information & Governance | `stakeholder_identification` | `q2_name` | `text` | `info` | `stakeholder_identification:q2` in `c1` | Designated IT contact (name and/or email address): |
| 8 | Application Information & Governance | `stakeholder_identification` | `q3` | `unique_choice` | `info` | — | Is there a designated data owner? (Data steward or governance officer responsible for information classification, acc... |
| 9 | Application Information & Governance | `stakeholder_identification` | `q3_name` | `text` | `info` | `stakeholder_identification:q3` in `c1` | Designated data owner (name and/or email address): |
| 10 | Application Information & Governance | `stakeholder_identification` | `q4` | `unique_choice` | `info` | — | Is the information about stakeholders updated in LeanIX / CMDB? (Stakeholder assignments registered and kept current ... |
| 11 | Application Information & Governance | `data_classification` | `q1` | `unique_choice` | `info` | — | What primary category of retail, commercial, or operational data is handled by the application? |
| 12 | Application Information & Governance | `data_classification` | `q2` | `unique_choice` | `info` | — | What would be the estimated business, legal, or operational impact if the application's data were exposed, breached, ... |
| 13 | Application Information & Governance | `data_classification` | `q3` | `unique_choice` | `info` | — | What category of personal data is processed by the application under GDPR? |
| 14 | Application Information & Governance | `data_classification` | `q4` | `unique_choice` | `info` | `data_classification:q3` in `c2, c3, c4` | What is the volume of data subjects (individuals) whose personal data is processed? |
| 15 | Application Information & Governance | `availability_classification` | `q1` | `unique_choice` | `info` | — | What is the required operational availability tier and Maximum Tolerable Downtime (MTD) for the application? |
| 16 | Application Information & Governance | `design_hosting` | `q1` | `unique_choice` | `new_app` | — | What is the planned delivery and hosting model of the application? |
| 17 | Application Information & Governance | `design_hosting` | `q2` | `unique_choice` | `new_app` | `design_hosting:q1` in `c1, c2` | Who are the intended users and what is the planned network exposure of the application? |
| 18 | Application Information & Governance | `design_hosting` | `q3` | `unique_choice` | `new_app` | `design_hosting:q1` in `c3` | Is the planned SaaS vendor ISO/IEC 27001 or SOC 2 Type II certified? |
| 19 | Application Information & Governance | `hosting` | `q1` | `unique_choice` | `existing_app` | — | What is the delivery and hosting model of the application? |
| 20 | Application Information & Governance | `hosting` | `q2` | `unique_choice` | `existing_app` | `hosting:q1` in `c1, c2` | Who are the intended users and what is the network exposure of the application? |
| 21 | Application Information & Governance | `hosting` | `q4` | `unique_choice` | `existing_app` | `hosting:q1` in `c1, c2, c3` | Can you answer the Application Security Baseline track (SSO federation, administrative MFA, and Role-Based Access Con... |
| 22 | Application Information & Governance | `hosting` | `q4_delegate` | `text` | `existing_app` | `hosting:q4` in `c2` | Application Security Baseline track: please specify who can answer (name, email address, or team): |
| 23 | Application Information & Governance | `hosting` | `q5` | `unique_choice` | `existing_app` | `hosting:q1` in `c1` | Can you answer the Custom Software Track (code-level session management, input validation, output encoding, debug sup... |
| 24 | Application Information & Governance | `hosting` | `q5_delegate` | `text` | `existing_app` | `hosting:q5` in `c2` | Custom Software Track: please specify who can answer (name, email address, or team): |
| 25 | Application Information & Governance | `hosting` | `q6` | `unique_choice` | `existing_app` | `hosting:q1` in `c2` | Can you answer the Bought Software Track (COTS deployment configuration hardening, vendor maintenance/support contrac... |
| 26 | Application Information & Governance | `hosting` | `q6_delegate` | `text` | `existing_app` | `hosting:q6` in `c2` | Bought Software Track (COTS): please specify who can answer (name, email address, or team): |
| 27 | Application Information & Governance | `hosting` | `q7` | `unique_choice` | `existing_app` | `hosting:q1` in `c1, c2` | Can you answer the Infrastructure & Hosting Security Track (secrets vault management, encryption at rest/transit, SIE... |
| 28 | Application Information & Governance | `hosting` | `q7_delegate` | `text` | `existing_app` | `hosting:q7` in `c2` | Infrastructure & Hosting Security Track: please specify who can answer (name, email address, or team): |
| 29 | Application Information & Governance | `hosting` | `q8` | `unique_choice` | `existing_app` | `hosting:q2` in `c2` | Can you answer the Internet-Facing Application Track (Cloudflare WAF, anti-DDoS, API rate limiting, and external pene... |
| 30 | Application Information & Governance | `hosting` | `q8_delegate` | `text` | `existing_app` | `hosting:q8` in `c2` | Internet-Facing Application Track: please specify who can answer (name, email address, or team): |
| 31 | Application Information & Governance | `hosting` | `q8b` | `unique_choice` | `existing_app` | `hosting:q2` in `c3` | Can you answer the Internal Internet-Exposed Application Track (Azure App Proxy with Entra ID pre-authentication & MF... |
| 32 | Application Information & Governance | `hosting` | `q8b_delegate` | `text` | `existing_app` | `hosting:q8b` in `c2` | Internal Internet-Exposed Application Track: please specify who can answer (name, email address, or team): |
| 33 | Application Information & Governance | `hosting` | `q9` | `unique_choice` | `existing_app` | `hosting:q1` in `c3` | Can you answer the SaaS Application Track (Master SaaS Agreement, confidentiality & encryption clauses, tenant admin ... |
| 34 | Application Information & Governance | `hosting` | `q9_delegate` | `text` | `existing_app` | `hosting:q9` in `c2` | SaaS Application Track: please specify who can answer (name, email address, or team): |
| 35 | Identity, Authentication & Access Control | `authentication_and_mfa` | `q1` | `unique_choice` | `baseline` | — | How do users authenticate to the application? |
| 36 | Identity, Authentication & Access Control | `authentication_and_mfa` | `q2` | `unique_choice` | `baseline` | `authentication_and_mfa:q1` in `c2, c3` | If direct or hybrid authentication is used, are strong password policies and brute-force lockout protections implemen... |
| 37 | Identity, Authentication & Access Control | `authentication_and_mfa` | `q3` | `unique_choice` | `baseline` | `authentication_and_mfa:q1` in `c2, c3` | If direct or hybrid authentication is used, is Multi-Factor Authentication (MFA) enforced for all administrative, pri... |
| 38 | Identity, Authentication & Access Control | `access_control_and_rbac` | `q1` | `unique_choice` | `baseline` | — | Have you defined roles and permissions for the application? (Is access controlled via granular roles (RBAC/ABAC) enfo... |
| 39 | Identity, Authentication & Access Control | `access_control_and_rbac` | `q2` | `unique_choice` | `baseline` | — | Is the application integrated with the enterprise Identity Governance and Administration (IGA) solution (such as Sail... |
| 40 | Identity, Authentication & Access Control | `access_control_and_rbac` | `q3` | `unique_choice` | `baseline` | `access_control_and_rbac:q1` in `c1` | Are user entitlements and privileged permissions reviewed and recertified on a periodic basis via formal recertificat... |
| 41 | Identity, Authentication & Access Control | `session_management` | `q1` | `unique_choice` | `custom_app` | — | Are session identifiers and API bearer tokens cryptographically secure, protected in transit/storage (e.g. HttpOnly, ... |
| 42 | Application Vulnerability Defense & Code Hygiene | `owasp_top_10_defenses` | `q1` | `unique_choice` | `custom_app` | — | Are server-side input validation and parameterized queries/ORMs enforced to prevent injection flaws (SQLi, command in... |
| 43 | Application Vulnerability Defense & Code Hygiene | `owasp_top_10_defenses` | `q2` | `unique_choice` | `custom_app` | — | Are context-aware output encoding, security headers (CSP), and generic production error handlers enforced to prevent ... |
| 44 | Application Vulnerability Defense & Code Hygiene | `file_upload_security` | `q1` | `unique_choice` | `custom_app` | — | Can files be uploaded to the application? (e.g., user attachments, documents, images, media, or data imports) |
| 45 | Application Vulnerability Defense & Code Hygiene | `file_upload_security` | `q2` | `unique_choice` | `custom_app` | `file_upload_security:q1` in `c2` | Are uploaded files validated via server-side magic byte inspection, assigned randomized filenames (UUIDs), and stripp... |
| 46 | Application Vulnerability Defense & Code Hygiene | `file_upload_security` | `q3` | `unique_choice` | `custom_app` | `file_upload_security:q1` in `c2` | Are uploaded files scanned for malware and stored exclusively in dedicated, non-executable private object storage (e.... |
| 47 | Cryptography & Secrets Management | `secrets_management` | `q1` | `unique_choice` | `infra` | — | Are application credentials, API keys, and cryptographic secrets stored exclusively in a dedicated secrets manager ra... |
| 48 | Cryptography & Secrets Management | `data_in_transit` | `q1` | `unique_choice` | `infra` | — | Is data encrypted during transit across external and internal network boundaries? (Specify protocols, algorithms and ... |
| 49 | Cryptography & Secrets Management | `data_at_rest` | `q1` | `unique_choice` | `infra` | — | Is data encrypted at rest? (Specify algorithms and key management: e.g., AES-256 / AES-GCM across databases, object s... |
| 50 | Secure SDLC & DevSecOps Automation | `automated_security_testing` | `q1` | `unique_choice` | `custom_app` | — | Is automated Static Application Security Testing (SAST) integrated into the CI/CD pipeline with blocking quality gates? |
| 51 | Secure SDLC & DevSecOps Automation | `automated_security_testing` | `q2` | `unique_choice` | `custom_app` | — | Is Dynamic Application Security Testing (DAST) or API security scanning performed automatically prior to release? |
| 52 | Secure SDLC & DevSecOps Automation | `supply_chain_and_dependencies` | `q1` | `unique_choice` | `custom_app` | — | Is Software Composition Analysis (SCA) automated in the CI/CD pipeline to detect known vulnerabilities in open-source... |
| 53 | Secure SDLC & DevSecOps Automation | `supply_chain_and_dependencies` | `q2` | `unique_choice` | `custom_app` | — | Is an accurate Software Bill of Materials (SBOM) maintained and audited for all released application artifacts? |
| 54 | Secure SDLC & DevSecOps Automation | `code_review_and_ci_cd_integrity` | `q1` | `unique_choice` | `custom_app` | — | Are mandatory peer code reviews enforced prior to merging changes into deployment branches? |
| 55 | Secure SDLC & DevSecOps Automation | `code_review_and_ci_cd_integrity` | `q2` | `unique_choice` | `custom_app` | — | Do repository branch protection rules block direct commits, force-pushes, and failing CI status checks on deployment ... |
| 56 | Secure SDLC & DevSecOps Automation | `vendor_secure_development` | `q1` | `unique_choice` | `cots_app` | — | Does the third-party COTS software vendor adhere to recognized secure coding standards and software development secur... |
| 57 | API Security & Edge Protections | `api_security_and_rate_limiting` | `q1` | `unique_choice` | `internet_facing` | — | Is inbound HTTP/HTTPS traffic routed through Cloudflare reverse proxy with Cloudflare WAF, anti-DDoS, and bot protect... |
| 58 | API Security & Edge Protections | `api_security_and_rate_limiting` | `q2` | `unique_choice` | `internet_facing` | — | Are API rate limiting, throttling, and payload size quotas enforced to prevent scraping and resource exhaustion? |
| 59 | API Security & Edge Protections | `internal_remote_access_proxy_vpn` | `q1` | `unique_choice` | `internal_internet_exposed` | — | Is external Internet access for remote/WFH internal users and/or outsourced contractors (e.g. accounting, call center... |
| 60 | Data Protection & Lifecycle Governance | `data_exchange` | `q1` | `unique_choice` | `custom_app`, `cots_app` | — | Does the application exchange data externally? (e.g., B2B transfers, automated API integrations, webhooks, or network... |
| 61 | Data Protection & Lifecycle Governance | `data_exchange` | `q2` | `unique_choice` | `custom_app`, `cots_app` | `data_exchange:q1` in `c2` | Is there a data exchange contract with the appropriate confidentiality clauses? (e.g., formal Data Processing Agreeme... |
| 62 | Data Protection & Lifecycle Governance | `non_prod_data` | `q1` | `unique_choice` | `custom_app`, `cots_app` | — | Are real production data records, live customer databases, or personal data utilized in non-production environments? ... |
| 63 | Data Protection & Lifecycle Governance | `non_prod_data` | `q2` | `unique_choice` | `custom_app`, `cots_app` | `non_prod_data:q1` in `c2` | How do you protect them? (Which sanitization or protection method is applied: cryptographic hashing, pseudonymisation... |
| 64 | Data Protection & Lifecycle Governance | `non_prod_data` | `q3` | `unique_choice` | `custom_app`, `cots_app` | `non_prod_data:q1` in `c2` | Do you clean the prod data after use in non-prod? (e.g., securely purging, sanitizing, or deleting production data on... |
| 65 | Data Protection & Lifecycle Governance | `data_destruction` | `q1` | `unique_choice` | `custom_app`, `cots_app` | — | Is there a data destruction process for this application? (e.g., documented data retention schedule and end-of-life p... |
| 66 | Data Protection & Lifecycle Governance | `data_destruction` | `q2` | `unique_choice` | `custom_app`, `cots_app` | `data_destruction:q1` in `c1` | Is the process compliant with the policy (responsibilities, methods, reporting)? (e.g., defined stakeholder roles, ap... |
| 67 | Security Logging & Monitoring | `security_event_logging` | `q1` | `unique_choice` | `infra` | — | Does the application log key security events (failed logins, privilege escalation, administrative changes, access to ... |
| 68 | Security Logging & Monitoring | `security_event_logging` | `q2` | `unique_choice` | `infra` | — | Are sensitive data fields (passwords, payment cards, tokens, PII) systematically sanitized/masked from application, d... |
| 69 | Security Logging & Monitoring | `centralized_monitoring_and_alerting` | `q1` | `unique_choice` | `infra` | — | Are application logs forwarded in near-real-time to a central SIEM/SOC platform with alerting rules for suspicious ac... |
| 70 | Penetration Testing & Resilience | `penetration_testing_and_vulnerability_management` | `q1` | `unique_choice` | `internet_facing` | — | Is independent penetration testing conducted on the application and underlying infrastructure at least annually by qu... |
| 71 | Penetration Testing & Resilience | `backup_and_disaster_recovery` | `q1` | `unique_choice` | `infra` | — | Are automated and encrypted backups maintained for application state and databases? |
| 72 | Penetration Testing & Resilience | `backup_and_disaster_recovery` | `q2` | `unique_choice` | `infra` | `backup_and_disaster_recovery:q1` in `c1` | Are backup restoration and disaster recovery drills tested at least annually against documented RTO/RPO targets? |
| 73 | Penetration Testing & Resilience | `os_patching` | `q1` | `unique_choice` | `infra` | — | Are operating system (OS) security patches, kernel updates, and host/container security updates applied automatically... |
| 74 | Penetration Testing & Resilience | `os_patching` | `q2` | `unique_choice` | `infra` | `os_patching:q1` in `c2` | If OS patching is not automatic, is there a formal patching schedule compliant with requirements? (e.g. documented re... |
| 75 | Penetration Testing & Resilience | `os_patching` | `q3` | `unique_choice` | `infra` | — | Does the application and infrastructure architecture allow no-downtime patching from a business perspective? (e.g., h... |
| 76 | Penetration Testing & Resilience | `cots_deployment_hardening` | `q1` | `unique_choice` | `cots_app` | — | Are default vendor credentials changed, sample modules removed, and configuration hardened against vendor or CIS benc... |
| 77 | Penetration Testing & Resilience | `cots_deployment_hardening` | `q2` | `unique_choice` | `cots_app` | — | Does the COTS software actively receive security patches and vulnerability updates from the vendor (under an active m... |
| 78 | Penetration Testing & Resilience | `cots_deployment_hardening` | `q3` | `unique_choice` | `cots_app` | `cots_deployment_hardening:q2` in `c1` | Are published vendor security patches, hotfixes, and critical vulnerability updates deployed within formal SLAs (Crit... |
| 79 | Penetration Testing & Resilience | `software_patchability_and_obsolescence` | `q1` | `unique_choice` | `custom_app`, `cots_app` | — | Are all core software components of the application (frameworks, programming language runtimes, libraries, databases,... |
| 80 | Penetration Testing & Resilience | `software_patchability_and_obsolescence` | `q2` | `unique_choice` | `custom_app`, `cots_app` | — | Is the software technically patchable and upgradable without prohibitive refactoring or breaking changes? (e.g., repe... |
| 81 | Penetration Testing & Resilience | `software_patchability_and_obsolescence` | `q3` | `unique_choice` | `custom_app`, `cots_app` | — | Does the product and engineering team have dedicated capacity, budget, and backlog prioritization allocated to apply ... |
| 82 | Penetration Testing & Resilience | `software_patchability_and_obsolescence` | `q4` | `unique_choice` | `custom_app`, `cots_app` | — | Is software obsolescence tracked against vendor or community End-of-Life (EOL) dates with a funded upgrade, migration... |
| 83 | SaaS Requirements & Vendor Security Exhibit | `saas_contract_compliance` | `q1` | `unique_choice` | `saas_app` | — | Is there a signed SaaS contract and binding Security Schedule? (e.g., legally executed Master Services Agreement / MS... |
| 84 | SaaS Requirements & Vendor Security Exhibit | `saas_contract_compliance` | `q2` | `unique_choice` | `saas_app` | — | Is the SaaS vendor ISO/IEC 27001 or SOC 2 Type II certified? |
| 85 | SaaS Requirements & Vendor Security Exhibit | `saas_contract_compliance` | `q3` | `unique_choice` | `saas_app` | `saas_contract_compliance:q2` in `c2` | Can you answer the Uncertified SaaS Vendor Track (detailed vendor security assessment: ISMS, awareness, workstation/m... |
| 86 | SaaS Requirements & Vendor Security Exhibit | `saas_contract_compliance` | `q3_delegate` | `text` | `saas_app` | `saas_contract_compliance:q3` in `c2` | Uncertified SaaS Vendor Track: please specify who can answer (name, email address, or team): |
| 87 | SaaS Requirements & Vendor Security Exhibit | `saas_governance_and_policy` | `q1` | `unique_choice` | `saas_uncertified` | — | Does the contract require the provider to maintain an Information Security Policy based on a recognized framework (su... |
| 88 | SaaS Requirements & Vendor Security Exhibit | `saas_governance_and_policy` | `q2` | `unique_choice` | `saas_uncertified` | — | Does the contract require the provider to maintain an active Information Security Management System (ISMS) and perfor... |
| 89 | SaaS Requirements & Vendor Security Exhibit | `saas_confidentiality_and_data_protection` | `q1` | `unique_choice` | `saas_app` | — | Does the contract require vendor personnel to sign confidentiality agreements (NDAs) and restrict access to customer ... |
| 90 | SaaS Requirements & Vendor Security Exhibit | `saas_confidentiality_and_data_protection` | `q2` | `unique_choice` | `saas_app` | — | Does the contract mandate data encryption for all customer data, both in transit (TLS 1.2+ / HTTPS) and at rest (e.g.... |
| 91 | SaaS Requirements & Vendor Security Exhibit | `saas_security_awareness` | `q1` | `unique_choice` | `saas_uncertified` | — | Does the contract require vendor personnel to be trained and sensitized to cybersecurity risks, data breaches, and no... |
| 92 | SaaS Requirements & Vendor Security Exhibit | `saas_security_awareness` | `q2` | `unique_choice` | `saas_uncertified` | — | Does the contract require formal security incident reporting procedures to be disseminated and maintained accessible ... |
| 93 | SaaS Requirements & Vendor Security Exhibit | `saas_iam` | `q1` | `unique_choice` | `saas_app` | — | Even when enterprise SSO is enabled, do local root, tenant-admin, and break-glass accounts on the SaaS management con... |
| 94 | SaaS Requirements & Vendor Security Exhibit | `saas_entitlements_and_privileges` | `q1` | `unique_choice` | `saas_uncertified` | — | Does the contract require the provider to apply least privilege and Role-Based Access Control (RBAC), restricting adm... |
| 95 | SaaS Requirements & Vendor Security Exhibit | `saas_entitlements_and_privileges` | `q2` | `unique_choice` | `saas_uncertified` | — | Does the contract require the provider to conduct periodic access reviews and recertifications of its internal person... |
| 96 | SaaS Requirements & Vendor Security Exhibit | `saas_logging_and_incidents` | `q1` | `unique_choice` | `saas_uncertified` | — | Does the contract require the SaaS solution to record tamper-resistant logs of logins, logouts, access, and administr... |
| 97 | SaaS Requirements & Vendor Security Exhibit | `saas_workstation_security` | `q1` | `unique_choice` | `saas_uncertified` | — | Does the contract require provider workstations to be protected by session auto-lock after inactivity, active local f... |
| 98 | SaaS Requirements & Vendor Security Exhibit | `saas_workstation_security` | `q2` | `unique_choice` | `saas_uncertified` | — | Does the contract require all workstations and removable media to be fully encrypted, governed by patch management an... |
| 99 | SaaS Requirements & Vendor Security Exhibit | `saas_mobile_security` | `q1` | `unique_choice` | `saas_uncertified` | — | Does the contract require mobile devices accessing the service to be governed by a formal MDM policy with mandatory d... |
| 100 | SaaS Requirements & Vendor Security Exhibit | `saas_network_security` | `q1` | `unique_choice` | `saas_uncertified` | — | Does the contract require the provider to enforce a formal network security policy with strict ingress/egress filteri... |
| 101 | SaaS Requirements & Vendor Security Exhibit | `saas_environment_isolation` | `q1` | `unique_choice` | `saas_uncertified` | — | Does the contract require the SaaS architecture to enforce robust logical or physical client environment isolation, t... |
| 102 | SaaS Requirements & Vendor Security Exhibit | `saas_secure_development` | `q1` | `unique_choice` | `saas_uncertified` | — | Does the contract require source code to be stored in secure repositories with mandatory peer reviews and strict segr... |
| 103 | SaaS Requirements & Vendor Security Exhibit | `saas_secure_development` | `q2` | `unique_choice` | `saas_uncertified` | — | Does the contract mandate that the provider adheres to formal secure SDLC standards (e.g., OWASP SAMM, ISO/IEC 27034)... |
| 104 | SaaS Requirements & Vendor Security Exhibit | `saas_web_app_security` | `q1` | `unique_choice` | `saas_uncertified` | — | Does the contract require exposed network ports and web services to be restricted to the strict minimum, with adminis... |
| 105 | SaaS Requirements & Vendor Security Exhibit | `saas_vulnerability_remediation_sla` | `q1` | `unique_choice` | `saas_uncertified` | — | Does the SaaS contract commit the provider to formal vulnerability remediation SLAs (e.g. Critical within 7 days, Hig... |
| 106 | SaaS Requirements & Vendor Security Exhibit | `saas_data_hosting_and_residency` | `q1` | `unique_choice` | `saas_app` | — | Does the contract mandate that all customer data (including primary databases, processing pipelines, and backups) be ... |
| 107 | SaaS Requirements & Vendor Security Exhibit | `saas_data_hosting_and_residency` | `q2` | `unique_choice` | `saas_app` | — | Is a formal Data Processing Agreement (DPA) executed with the vendor that incorporates all mandatory GDPR Article 28 ... |
| 108 | SaaS Requirements & Vendor Security Exhibit | `saas_data_hosting_and_residency` | `q3` | `unique_choice` | `saas_app` | — | Does the contract mandate prior written authorization or advance notice before engaging or replacing sub-processors, ... |
| 109 | SaaS Requirements & Vendor Security Exhibit | `saas_data_hosting_and_residency` | `q4` | `unique_choice` | `saas_app` | — | Does the contract or DPA establish a binding obligation for the vendor to notify the customer without undue delay (wi... |
| 110 | SaaS Requirements & Vendor Security Exhibit | `saas_data_hosting_and_residency` | `q5` | `unique_choice` | `saas_app` | — | Does the vendor provide technical mechanisms or contractual commitments to assist the customer in fulfilling Data Sub... |
| 111 | SaaS Requirements & Vendor Security Exhibit | `saas_physical_security` | `q1` | `unique_choice` | `saas_uncertified` | — | Does the contract require provider facilities and datacenters to be secured with badge access controls, sensitive zon... |
| 112 | SaaS Requirements & Vendor Security Exhibit | `saas_backup_and_business_continuity` | `q1` | `unique_choice` | `saas_uncertified` | — | Does the contract require automated backups to be encrypted, immutable, and verified through regular documented resto... |
| 113 | SaaS Requirements & Vendor Security Exhibit | `saas_backup_and_business_continuity` | `q2` | `unique_choice` | `saas_uncertified` | — | Does the contract require the provider to maintain documented BCP/DRP plans tested at least annually, with contractua... |
| 114 | SaaS Requirements & Vendor Security Exhibit | `saas_subcontractor_management` | `q1` | `unique_choice` | `saas_uncertified` | — | Does the contract require the vendor to perform formal security due diligence on subcontractors, enforce back-to-back... |
| 115 | SaaS Requirements & Vendor Security Exhibit | `saas_subcontractor_management` | `q2` | `unique_choice` | `saas_uncertified` | — | Does the contract explicitly prohibit the provider and its sub-processors from using customer data to train or fine-t... |
| 116 | SaaS Requirements & Vendor Security Exhibit | `saas_audit_and_compliance` | `q1` | `unique_choice` | `saas_app` | — | Does the contract legally grant the client (or an authorized independent third party) the right to audit the provider... |
| 117 | SaaS Requirements & Vendor Security Exhibit | `saas_audit_and_compliance` | `q2` | `unique_choice` | `saas_app` | — | How is independent penetration testing governed and performed on the SaaS platform? |
| 118 | SaaS Requirements & Vendor Security Exhibit | `saas_pci_dss` | `q1` | `unique_choice` | `saas_app` | — | Is the application or service in scope for PCI DSS? (e.g., processes, stores, or transmits cardholder data, connects ... |
| 119 | SaaS Requirements & Vendor Security Exhibit | `saas_pci_dss` | `q2` | `unique_choice` | `saas_app` | `saas_pci_dss:q1` in `c2` | If in scope for PCI DSS, is the SaaS vendor PCI DSS certified (with a valid annual Attestation of Compliance / AOC co... |
| 120 | SaaS Requirements & Vendor Security Exhibit | `saas_pci_dss` | `q3` | `unique_choice` | `saas_app` | `saas_pci_dss:q1` in `c2` | If in scope for PCI DSS, does the contract require the provider to maintain active PCI DSS certification, provide an ... |
| 121 | SaaS Requirements & Vendor Security Exhibit | `saas_non_conformity_remediation` | `q1` | `unique_choice` | `saas_app` | — | Does the contract mandate formal remediation plans and compensatory measures for identified security gaps, with expli... |

---

## 3. Detailed Questions by Chapter

<a id="info"></a>
### Application Information & Governance (`info`)

*Basic application profiling, ownership, hosting, exposure, and architecture context.*

#### Node: Application Description & Business Purpose (`application_description`)
- **URN**: `urn:intuitem:risk:req_node:appsec:application_description`
- **Implementation Groups**: `info`
- **Description**: Describe what the application is doing, including its lifecycle stage, primary functional domain, business capabilities, and operational scope.

##### Q1. `application_description:q3`
- **URN**: `urn:intuitem:risk:req_node:appsec:application_description:q3`
- **Question**: What is the current lifecycle stage of the application?
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: To be built *(selects IG: new_app)*
  - `c2`: Existing app *(selects IG: existing_app)*

##### Q2. `application_description:q1`
- **URN**: `urn:intuitem:risk:req_node:appsec:application_description:q1`
- **Question**: What is the primary functional domain and business purpose of the application?
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Customer-Facing & Digital Commerce (e-commerce, customer portals, public web services, mobile apps)
  - `c2`: Internal Operations & Enterprise Management (ERP, CRM, HR, finance, supply chain, intranet)
  - `c3`: Data Analytics, AI & Business Intelligence (data warehouse, ETL pipelines, reporting, ML models)
  - `c4`: Integration Middleware & Core APIs (API gateways, message brokers, microservices hub)
  - `c5`: Infrastructure, Platform & DevOps Management (CI/CD, monitoring, ITSM, security tooling)
  - `c6`: Other / Specialized Functional Purpose

##### Q3. `application_description:q1_other`
- **URN**: `urn:intuitem:risk:req_node:appsec:application_description:q1_other`
- **Question**: Please specify the primary functional domain and business purpose of the application:
- **Type**: `text`
- **Depends On**: `application_description:q1` (any of: `c6`)

#### Node: Stakeholder identification (`stakeholder_identification`)
- **URN**: `urn:intuitem:risk:req_node:appsec:stakeholder_identification`
- **Implementation Groups**: `info`
- **Description**: Stakeholders have been identified for the application

##### Q4. `stakeholder_identification:q1`
- **URN**: `urn:intuitem:risk:req_node:appsec:stakeholder_identification:q1`
- **Question**: Is there a designated business contact? (Designated business owner or product sponsor accountable for business processes, functionality, and risk acceptance)
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Yes *(30 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

##### Q5. `stakeholder_identification:q1_name`
- **URN**: `urn:intuitem:risk:req_node:appsec:stakeholder_identification:q1_name`
- **Question**: Designated business contact (name and/or email address):
- **Type**: `text`
- **Depends On**: `stakeholder_identification:q1` (any of: `c1`)

##### Q6. `stakeholder_identification:q2`
- **URN**: `urn:intuitem:risk:req_node:appsec:stakeholder_identification:q2`
- **Question**: Is there a designated IT contact? (Technical lead or engineer responsible for maintenance, infrastructure, deployment, and operational support)
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Yes *(30 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

##### Q7. `stakeholder_identification:q2_name`
- **URN**: `urn:intuitem:risk:req_node:appsec:stakeholder_identification:q2_name`
- **Question**: Designated IT contact (name and/or email address):
- **Type**: `text`
- **Depends On**: `stakeholder_identification:q2` (any of: `c1`)

##### Q8. `stakeholder_identification:q3`
- **URN**: `urn:intuitem:risk:req_node:appsec:stakeholder_identification:q3`
- **Question**: Is there a designated data owner? (Data steward or governance officer responsible for information classification, access authorization, and regulatory compliance)
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Yes *(25 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

##### Q9. `stakeholder_identification:q3_name`
- **URN**: `urn:intuitem:risk:req_node:appsec:stakeholder_identification:q3_name`
- **Question**: Designated data owner (name and/or email address):
- **Type**: `text`
- **Depends On**: `stakeholder_identification:q3` (any of: `c1`)

##### Q10. `stakeholder_identification:q4`
- **URN**: `urn:intuitem:risk:req_node:appsec:stakeholder_identification:q4`
- **Question**: Is the information about stakeholders updated in LeanIX / CMDB? (Stakeholder assignments registered and kept current in the enterprise inventory or service catalog)
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Yes *(15 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

#### Node: Data classification (`data_classification`)
- **URN**: `urn:intuitem:risk:req_node:appsec:data_classification`
- **Implementation Groups**: `info`
- **Description**: Classify data handled by the application according to organizational policy, evaluating online retail data categories, potential disclosure harm, and GDPR profiling.

##### Q11. `data_classification:q1`
- **URN**: `urn:intuitem:risk:req_node:appsec:data_classification:q1`
- **Question**: What primary category of retail, commercial, or operational data is handled by the application?
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Public storefront & marketing data (e.g. published product catalogs, descriptions, size guides, active retail prices, delivery and returns policies)
  - `c2`: Internal retail operations & logistics records (e.g. routine warehouse SOPs, staff training materials, aggregated order-volume dashboards, non-sensitive sales metrics)
  - `c3`: Confidential commercial, merchant, or customer data (e.g. supplier purchase costs and margins, unreleased pricing strategies, detailed inventory forecasts, customer support conversations, order & return records)
  - `c4`: Critical financial assets, secrets, or anti-fraud algorithms (e.g. customer payment cardholder data [PCI-DSS], refund bank accounts, production root credentials / API keys, fraud-detection evasion rules & thresholds)

##### Q12. `data_classification:q2`
- **URN**: `urn:intuitem:risk:req_node:appsec:data_classification:q2`
- **Question**: What would be the estimated business, legal, or operational impact if the application's data were exposed, breached, or leaked?
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Negligible / Zero impact (Information is intended for public consumption; disclosure causes zero organizational or financial harm)
  - `c2`: Minor operational friction (Internal workforce confusion or procedural inconvenience; no external financial, customer, or regulatory impact)
  - `c3`: Moderate to severe harm (Loss of competitive advantage, supplier disputes, customer churn, breach of commercial contracts, or standard regulatory scrutiny)
  - `c4`: Catastrophic or existential impact (Direct financial theft, payment card brand sanctions/fines, critical legal liability, systemic loss of customer trust, or severe statutory penalties)

##### Q13. `data_classification:q3`
- **URN**: `urn:intuitem:risk:req_node:appsec:data_classification:q3`
- **Question**: What category of personal data is processed by the application under GDPR?
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: No personal data
  - `c2`: Contact data of employees
  - `c3`: Contact and order details about customers
  - `c4`: HR and financial details about employees and customer payment data

##### Q14. `data_classification:q4`
- **URN**: `urn:intuitem:risk:req_node:appsec:data_classification:q4`
- **Question**: What is the volume of data subjects (individuals) whose personal data is processed?
- **Type**: `unique_choice`
- **Depends On**: `data_classification:q3` (any of: `c2`, `c3`, `c4`)
- **Choices**:
  - `c1`: Low volume (Fewer than 1,000 individuals / data subjects)
  - `c2`: Medium volume (1,000 to 100,000 individuals / data subjects)
  - `c3`: High volume / Large scale processing under GDPR (More than 100,000 individuals, or systemic nationwide monitoring)

#### Node: Availability & Business Criticality Classification (`availability_classification`)
- **URN**: `urn:intuitem:risk:req_node:appsec:availability_classification`
- **Implementation Groups**: `info`
- **Description**: Classify the operational availability tier and Maximum Tolerable Downtime (MTD) of the application to quantify business impact for outage, DDoS, backup/DR, OS patching, and service-continuity risk scenarios.

##### Q15. `availability_classification:q1`
- **URN**: `urn:intuitem:risk:req_node:appsec:availability_classification:q1`
- **Question**: What is the required operational availability tier and Maximum Tolerable Downtime (MTD) for the application?
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Low / Non-Critical (Outage > 72 hours tolerable; internal archives, batch utilities, or non-essential tools)
  - `c2`: Medium / Standard Business (Outage 24-72 hours tolerable; internal back-office workflows with manual workarounds)
  - `c3`: High / Business-Critical (Outage 4-24 hours tolerable; order fulfillment, logistics, core ERP, or customer support platforms)
  - `c4`: Critical / Mission-Critical (Outage < 4 hours / 24x7 real-time; public storefront checkout, payment processing, or core identity/API gateways)

#### Node: Application Delivery & Network Exposure (New Application) (`design_hosting`)
- **URN**: `urn:intuitem:risk:req_node:appsec:design_hosting`
- **Implementation Groups**: `new_app`
- **Description**: Determine the planned delivery and hosting model (Custom software, Bought COTS, or third-party SaaS), planned network exposure (for self-hosted apps), and planned SaaS vendor certification status. For new applications to be built, operational "what is in place" questions and track delegation ("who can answer") questions are intentionally skipped; these answers scope the applicable security controls provisioned in 'to_do' status.

##### Q16. `design_hosting:q1`
- **URN**: `urn:intuitem:risk:req_node:appsec:design_hosting:q1`
- **Question**: What is the planned delivery and hosting model of the application?
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Custom software created and deployed by my teams (In-house development)
  - `c2`: Bought software deployed by my teams (COTS / Vendor package)
  - `c3`: SaaS (Third-party software hosted and operated by a vendor)

##### Q17. `design_hosting:q2`
- **URN**: `urn:intuitem:risk:req_node:appsec:design_hosting:q2`
- **Question**: Who are the intended users and what is the planned network exposure of the application?
- **Type**: `unique_choice`
- **Depends On**: `design_hosting:q1` (any of: `c1`, `c2`)
- **Choices**:
  - `c1`: Internal network / M2M systems only (no remote or Internet access) *(100 pts; compute_result: true)*
  - `c2`: Public / External users (B2C customers, B2B partners, or public APIs) — Internet-facing *(100 pts; compute_result: true)*
  - `c3`: Internal users (incl. work-from-home) and/or outsourced contractors (e.g. accounting, call centers) — Internet-exposed *(100 pts; compute_result: true)*

##### Q18. `design_hosting:q3`
- **URN**: `urn:intuitem:risk:req_node:appsec:design_hosting:q3`
- **Question**: Is the planned SaaS vendor ISO/IEC 27001 or SOC 2 Type II certified?
- **Type**: `unique_choice`
- **Depends On**: `design_hosting:q1` (any of: `c3`)
- **Choices**:
  - `c1`: Yes - Certified under ISO/IEC 27001 or SOC 2 Type II
  - `c2`: No - Not certified (or certification status not yet confirmed)

#### Node: Application Delivery & Network Exposure (`hosting`)
- **URN**: `urn:intuitem:risk:req_node:appsec:hosting`
- **Implementation Groups**: `existing_app`
- **Description**: Determine the application delivery and hosting model (Custom software, Bought COTS, or third-party SaaS), its network exposure (for self-hosted apps), and designate whether the initial respondent can answer each triggered implementation track or specify who can answer. Recommended respondents: Lead Application Architect or Technical Lead (delivery model), Cloud / Network Security Engineer (network exposure), and Application Custodian / Audit Admin (track routing).

##### Q19. `hosting:q1`
- **URN**: `urn:intuitem:risk:req_node:appsec:hosting:q1`
- **Question**: What is the delivery and hosting model of the application?
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Custom software created and deployed by my teams (In-house development)
  - `c2`: Bought software deployed by my teams (COTS / Vendor package)
  - `c3`: SaaS (Third-party software hosted and operated by a vendor)

##### Q20. `hosting:q2`
- **URN**: `urn:intuitem:risk:req_node:appsec:hosting:q2`
- **Question**: Who are the intended users and what is the network exposure of the application?
- **Type**: `unique_choice`
- **Depends On**: `hosting:q1` (any of: `c1`, `c2`)
- **Choices**:
  - `c1`: Internal network / M2M systems only (no remote or Internet access) *(100 pts; compute_result: true)*
  - `c2`: Public / External users (B2C customers, B2B partners, or public APIs) — Internet-facing *(100 pts; compute_result: true)*
  - `c3`: Internal users (incl. work-from-home) and/or outsourced contractors (e.g. accounting, call centers) — Internet-exposed *(100 pts; compute_result: true)*

##### Q21. `hosting:q4`
- **URN**: `urn:intuitem:risk:req_node:appsec:hosting:q4`
- **Question**: Can you answer the Application Security Baseline track (SSO federation, administrative MFA, and Role-Based Access Control [RBAC]), or does somebody else have to?
- **Type**: `unique_choice`
- **Depends On**: `hosting:q1` (any of: `c1`, `c2`, `c3`)
- **Choices**:
  - `c1`: I can answer this track *(selects IG: baseline)*
  - `c2`: Somebody else has to answer this track

##### Q22. `hosting:q4_delegate`
- **URN**: `urn:intuitem:risk:req_node:appsec:hosting:q4_delegate`
- **Question**: Application Security Baseline track: please specify who can answer (name, email address, or team):
- **Type**: `text`
- **Depends On**: `hosting:q4` (any of: `c2`)

##### Q23. `hosting:q5`
- **URN**: `urn:intuitem:risk:req_node:appsec:hosting:q5`
- **Question**: Can you answer the Custom Software Track (code-level session management, input validation, output encoding, debug suppression, and CI/CD SAST/DAST/SCA pipelines), or does somebody else have to?
- **Type**: `unique_choice`
- **Depends On**: `hosting:q1` (any of: `c1`)
- **Choices**:
  - `c1`: I can answer this track *(selects IG: custom_app)*
  - `c2`: Somebody else has to answer this track

##### Q24. `hosting:q5_delegate`
- **URN**: `urn:intuitem:risk:req_node:appsec:hosting:q5_delegate`
- **Question**: Custom Software Track: please specify who can answer (name, email address, or team):
- **Type**: `text`
- **Depends On**: `hosting:q5` (any of: `c2`)

##### Q25. `hosting:q6`
- **URN**: `urn:intuitem:risk:req_node:appsec:hosting:q6`
- **Question**: Can you answer the Bought Software Track (COTS deployment configuration hardening, vendor maintenance/support contracts, and patch SLAs), or does somebody else have to?
- **Type**: `unique_choice`
- **Depends On**: `hosting:q1` (any of: `c2`)
- **Choices**:
  - `c1`: I can answer this track *(selects IG: cots_app)*
  - `c2`: Somebody else has to answer this track

##### Q26. `hosting:q6_delegate`
- **URN**: `urn:intuitem:risk:req_node:appsec:hosting:q6_delegate`
- **Question**: Bought Software Track (COTS): please specify who can answer (name, email address, or team):
- **Type**: `text`
- **Depends On**: `hosting:q6` (any of: `c2`)

##### Q27. `hosting:q7`
- **URN**: `urn:intuitem:risk:req_node:appsec:hosting:q7`
- **Question**: Can you answer the Infrastructure & Hosting Security Track (secrets vault management, encryption at rest/transit, SIEM logging, backup & DR, and host OS patching), or does somebody else have to?
- **Type**: `unique_choice`
- **Depends On**: `hosting:q1` (any of: `c1`, `c2`)
- **Choices**:
  - `c1`: I can answer this track *(selects IG: infra)*
  - `c2`: Somebody else has to answer this track

##### Q28. `hosting:q7_delegate`
- **URN**: `urn:intuitem:risk:req_node:appsec:hosting:q7_delegate`
- **Question**: Infrastructure & Hosting Security Track: please specify who can answer (name, email address, or team):
- **Type**: `text`
- **Depends On**: `hosting:q7` (any of: `c2`)

##### Q29. `hosting:q8`
- **URN**: `urn:intuitem:risk:req_node:appsec:hosting:q8`
- **Question**: Can you answer the Internet-Facing Application Track (Cloudflare WAF, anti-DDoS, API rate limiting, and external penetration testing), or does somebody else have to?
- **Type**: `unique_choice`
- **Depends On**: `hosting:q2` (any of: `c2`)
- **Choices**:
  - `c1`: I can answer this track *(selects IG: internet_facing)*
  - `c2`: Somebody else has to answer this track

##### Q30. `hosting:q8_delegate`
- **URN**: `urn:intuitem:risk:req_node:appsec:hosting:q8_delegate`
- **Question**: Internet-Facing Application Track: please specify who can answer (name, email address, or team):
- **Type**: `text`
- **Depends On**: `hosting:q8` (any of: `c2`)

##### Q31. `hosting:q8b`
- **URN**: `urn:intuitem:risk:req_node:appsec:hosting:q8b`
- **Question**: Can you answer the Internal Internet-Exposed Application Track (Azure App Proxy with Entra ID pre-authentication & MFA/Conditional Access, or corporate VPN / VDI for WFH users and outsourced contractors), or does somebody else have to?
- **Type**: `unique_choice`
- **Depends On**: `hosting:q2` (any of: `c3`)
- **Choices**:
  - `c1`: I can answer this track *(selects IG: internal_internet_exposed)*
  - `c2`: Somebody else has to answer this track

##### Q32. `hosting:q8b_delegate`
- **URN**: `urn:intuitem:risk:req_node:appsec:hosting:q8b_delegate`
- **Question**: Internal Internet-Exposed Application Track: please specify who can answer (name, email address, or team):
- **Type**: `text`
- **Depends On**: `hosting:q8b` (any of: `c2`)

##### Q33. `hosting:q9`
- **URN**: `urn:intuitem:risk:req_node:appsec:hosting:q9`
- **Question**: Can you answer the SaaS Application Track (Master SaaS Agreement, confidentiality & encryption clauses, tenant admin MFA, EU data residency, audit rights, and non-conformity remedies), or does somebody else have to?
- **Type**: `unique_choice`
- **Depends On**: `hosting:q1` (any of: `c3`)
- **Choices**:
  - `c1`: I can answer this track *(selects IG: saas_app)*
  - `c2`: Somebody else has to answer this track

##### Q34. `hosting:q9_delegate`
- **URN**: `urn:intuitem:risk:req_node:appsec:hosting:q9_delegate`
- **Question**: SaaS Application Track: please specify who can answer (name, email address, or team):
- **Type**: `text`
- **Depends On**: `hosting:q9` (any of: `c2`)

<a id="iam_chapter"></a>
### Identity, Authentication & Access Control (`iam_chapter`)

*Enforce strong authentication, Multi-Factor Authentication (MFA), federated SSO, and granular authorization controls.*

#### Node: Centralized Identity, Authentication & MFA (`authentication_and_mfa`)
- **URN**: `urn:intuitem:risk:req_node:appsec:authentication_and_mfa`
- **Implementation Groups**: `baseline`
- **Description**: Enforce centralized enterprise Identity Provider (SSO), strong credential hygiene, and Multi-Factor Authentication (MFA) for administrative and privileged access.

##### Q35. `authentication_and_mfa:q1`
- **URN**: `urn:intuitem:risk:req_node:appsec:authentication_and_mfa:q1`
- **Question**: How do users authenticate to the application?
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Enterprise SSO exclusively (SAML 2.0 / OIDC federated IdP, with no local accounts) *(100 pts; compute_result: true)*
  - `c2`: Hybrid: Enterprise SSO for users, with local admin / break-glass or external accounts *(40 pts; compute_result: true)*
  - `c3`: Direct / Local application authentication only (Username & Password) *(0 pts)*
  - `c4`: Machine-to-Machine / API only (mTLS, OAuth2 Client Credentials, or signed tokens; no interactive user login) *(100 pts; compute_result: true)*
  - `c_planned`: Remediation planned / In progress: Enterprise SSO federation (SAML 2.0 / OIDC) or M2M authentication migration scheduled *(50 pts; compute_result: true)*

##### Q36. `authentication_and_mfa:q2`
- **URN**: `urn:intuitem:risk:req_node:appsec:authentication_and_mfa:q2`
- **Question**: If direct or hybrid authentication is used, are strong password policies and brute-force lockout protections implemented for local accounts?
- **Type**: `unique_choice`
- **Depends On**: `authentication_and_mfa:q1` (any of: `c2`, `c3`)
- **Choices**:
  - `c1`: Yes *(30 pts; compute_result: true)*
  - `c_planned`: Remediation planned / In progress (documented in backlog, pending deployment) *(15 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

##### Q37. `authentication_and_mfa:q3`
- **URN**: `urn:intuitem:risk:req_node:appsec:authentication_and_mfa:q3`
- **Question**: If direct or hybrid authentication is used, is Multi-Factor Authentication (MFA) enforced for all administrative, privileged, and break-glass access?
- **Type**: `unique_choice`
- **Depends On**: `authentication_and_mfa:q1` (any of: `c2`, `c3`)
- **Choices**:
  - `c1`: Yes *(30 pts; compute_result: true)*
  - `c_planned`: Remediation planned / In progress (documented in backlog, pending deployment) *(15 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

#### Node: Authorization, RBAC, IGA & Access Recertifications (`access_control_and_rbac`)
- **URN**: `urn:intuitem:risk:req_node:appsec:access_control_and_rbac`
- **Implementation Groups**: `baseline`
- **Description**: Enforce least privilege via granular RBAC/ABAC, integrate with enterprise Identity Governance & Administration (SailPoint), and perform periodic access recertifications.

##### Q38. `access_control_and_rbac:q1`
- **URN**: `urn:intuitem:risk:req_node:appsec:access_control_and_rbac:q1`
- **Question**: Have you defined roles and permissions for the application? (Is access controlled via granular roles (RBAC/ABAC) enforcing least privilege across all business functions and APIs?)
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Yes *(50 pts; compute_result: true)*
  - `c_planned`: Remediation planned / In progress (documented in backlog, pending deployment) *(25 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

##### Q39. `access_control_and_rbac:q2`
- **URN**: `urn:intuitem:risk:req_node:appsec:access_control_and_rbac:q2`
- **Question**: Is the application integrated with the enterprise Identity Governance and Administration (IGA) solution (such as SailPoint) for centralized user lifecycle, role management, and automated provisioning/deprovisioning?
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Yes *(25 pts; compute_result: true)*
  - `c_planned`: Remediation planned / In progress (documented in backlog, pending deployment) *(12 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

##### Q40. `access_control_and_rbac:q3`
- **URN**: `urn:intuitem:risk:req_node:appsec:access_control_and_rbac:q3`
- **Question**: Are user entitlements and privileged permissions reviewed and recertified on a periodic basis via formal recertification campaigns (e.g., SailPoint certification campaigns at least annually for standard users, biannually for privileged accounts)?
- **Type**: `unique_choice`
- **Depends On**: `access_control_and_rbac:q1` (any of: `c1`)
- **Choices**:
  - `c1`: Yes *(25 pts; compute_result: true)*
  - `c_planned`: Remediation planned – Process/SLA defined and scheduled for rollout *(12 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

#### Node: Secure Session Management (`session_management`)
- **URN**: `urn:intuitem:risk:req_node:appsec:session_management`
- **Implementation Groups**: `custom_app`
- **Description**: Enforce cryptographically secure session identifiers and API bearer tokens, idle timeouts, secure cookie flags (HttpOnly, Secure, SameSite), and token invalidation on logout.

##### Q41. `session_management:q1`
- **URN**: `urn:intuitem:risk:req_node:appsec:session_management:q1`
- **Question**: Are session identifiers and API bearer tokens cryptographically secure, protected in transit/storage (e.g. HttpOnly, Secure, SameSite cookie flags or secure token storage), and invalidated upon logout, expiration, or inactivity?
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Yes *(100 pts; compute_result: true)*
  - `c_planned`: Remediation planned / In progress (documented in backlog, pending deployment) *(50 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

<a id="app_defenses_chapter"></a>
### Application Vulnerability Defense & Code Hygiene (`app_defenses_chapter`)

*Protect custom applications against OWASP Top 10 injection flaws, cross-site scripting, insecure file uploads, and information disclosure through secure programming and input/output handling.*

#### Node: OWASP Top 10 Secure Coding & Defenses (`owasp_top_10_defenses`)
- **URN**: `urn:intuitem:risk:req_node:appsec:owasp_top_10_defenses`
- **Implementation Groups**: `custom_app`
- **Description**: Enforce secure coding guidelines and defenses against OWASP Top 10 vulnerabilities, including input validation, parameterized queries, context-aware output encoding, and secure error handling.

##### Q42. `owasp_top_10_defenses:q1`
- **URN**: `urn:intuitem:risk:req_node:appsec:owasp_top_10_defenses:q1`
- **Question**: Are server-side input validation and parameterized queries/ORMs enforced to prevent injection flaws (SQLi, command injection, SSRF)?
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Yes *(50 pts; compute_result: true)*
  - `c_planned`: Remediation planned / In progress (documented in backlog, pending deployment) *(25 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

##### Q43. `owasp_top_10_defenses:q2`
- **URN**: `urn:intuitem:risk:req_node:appsec:owasp_top_10_defenses:q2`
- **Question**: Are context-aware output encoding, security headers (CSP), and generic production error handlers enforced to prevent XSS and stack-trace leakage?
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Yes *(50 pts; compute_result: true)*
  - `c_planned`: Remediation planned / In progress (documented in backlog, pending deployment) *(25 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

#### Node: File Upload Security & Malware Hygiene (`file_upload_security`)
- **URN**: `urn:intuitem:risk:req_node:appsec:file_upload_security`
- **Implementation Groups**: `custom_app`
- **Description**: Enforce strict file upload validation (magic bytes, path isolation, randomized filenames) and segregated storage with automated malware scanning.

##### Q44. `file_upload_security:q1`
- **URN**: `urn:intuitem:risk:req_node:appsec:file_upload_security:q1`
- **Question**: Can files be uploaded to the application? (e.g., user attachments, documents, images, media, or data imports)
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: No *(100 pts; compute_result: true)*
  - `c2`: Yes *(0 pts)*

##### Q45. `file_upload_security:q2`
- **URN**: `urn:intuitem:risk:req_node:appsec:file_upload_security:q2`
- **Question**: Are uploaded files validated via server-side magic byte inspection, assigned randomized filenames (UUIDs), and stripped of path traversal characters?
- **Type**: `unique_choice`
- **Depends On**: `file_upload_security:q1` (any of: `c2`)
- **Choices**:
  - `c1`: Yes *(50 pts; compute_result: true)*
  - `c_planned`: Remediation planned / In progress (documented in backlog, pending deployment) *(25 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

##### Q46. `file_upload_security:q3`
- **URN**: `urn:intuitem:risk:req_node:appsec:file_upload_security:q3`
- **Question**: Are uploaded files scanned for malware and stored exclusively in dedicated, non-executable private object storage (e.g. private S3 with presigned URLs)?
- **Type**: `unique_choice`
- **Depends On**: `file_upload_security:q1` (any of: `c2`)
- **Choices**:
  - `c1`: Yes *(50 pts; compute_result: true)*
  - `c_planned`: Remediation planned / In progress (documented in backlog, pending deployment) *(25 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

<a id="crypto_chapter"></a>
### Cryptography & Secrets Management (`crypto_chapter`)

*Enforce cryptographic protection for data in transit and at rest, and maintain centralized secrets management.*

#### Node: Centralized Secrets Management (`secrets_management`)
- **URN**: `urn:intuitem:risk:req_node:appsec:secrets_management`
- **Implementation Groups**: `infra`
- **Description**: Eliminate hardcoded credentials and store all API keys, database tokens, and certificates in dedicated secrets vaults.

##### Q47. `secrets_management:q1`
- **URN**: `urn:intuitem:risk:req_node:appsec:secrets_management:q1`
- **Question**: Are application credentials, API keys, and cryptographic secrets stored exclusively in a dedicated secrets manager rather than in code or configuration files?
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Yes *(100 pts; compute_result: true)*
  - `c_planned`: Remediation planned / In progress (documented in backlog, pending deployment) *(50 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

#### Node: Encryption in Transit (`data_in_transit`)
- **URN**: `urn:intuitem:risk:req_node:appsec:data_in_transit`
- **Implementation Groups**: `infra`
- **Description**: Enforce strong cryptographic transport protocols (TLS 1.2+, TLS 1.3, mTLS) across all external and internal network communications.

##### Q48. `data_in_transit:q1`
- **URN**: `urn:intuitem:risk:req_node:appsec:data_in_transit:q1`
- **Question**: Is data encrypted during transit across external and internal network boundaries? (Specify protocols, algorithms and methods: e.g., TLS 1.2 / TLS 1.3 with AES-GCM or ChaCha20, HTTPS with HSTS, mTLS for service APIs, SSHv2, or IPsec)
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Yes *(100 pts; compute_result: true)*
  - `c_planned`: Remediation planned / In progress (documented in backlog, pending deployment) *(50 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

#### Node: Encryption at Rest (`data_at_rest`)
- **URN**: `urn:intuitem:risk:req_node:appsec:data_at_rest`
- **Implementation Groups**: `infra`
- **Description**: Encrypt data at rest in databases, file systems, and backups.

##### Q49. `data_at_rest:q1`
- **URN**: `urn:intuitem:risk:req_node:appsec:data_at_rest:q1`
- **Question**: Is data encrypted at rest? (Specify algorithms and key management: e.g., AES-256 / AES-GCM across databases, object storage, file systems, disk volumes, and backups with centralized KMS, HSM, or TDE)
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Yes *(100 pts; compute_result: true)*
  - `c_planned`: Remediation planned / In progress (documented in backlog, pending deployment) *(50 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

<a id="sdlc_chapter"></a>
### Secure SDLC & DevSecOps Automation (`sdlc_chapter`)

*Integrate security automation into CI/CD pipelines, track dependencies and SBOMs, and verify vendor secure coding practices.*

#### Node: Automated Security Testing (SAST & DAST) (`automated_security_testing`)
- **URN**: `urn:intuitem:risk:req_node:appsec:automated_security_testing`
- **Implementation Groups**: `custom_app`
- **Description**: Integrate automated Static Application Security Testing (SAST) and Dynamic Application Security Testing (DAST) into CI/CD build pipelines.

##### Q50. `automated_security_testing:q1`
- **URN**: `urn:intuitem:risk:req_node:appsec:automated_security_testing:q1`
- **Question**: Is automated Static Application Security Testing (SAST) integrated into the CI/CD pipeline with blocking quality gates?
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Yes *(50 pts; compute_result: true)*
  - `c_planned`: Remediation planned / In progress (documented in backlog, pending deployment) *(25 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

##### Q51. `automated_security_testing:q2`
- **URN**: `urn:intuitem:risk:req_node:appsec:automated_security_testing:q2`
- **Question**: Is Dynamic Application Security Testing (DAST) or API security scanning performed automatically prior to release?
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Yes *(50 pts; compute_result: true)*
  - `c_planned`: Remediation planned / In progress (documented in backlog, pending deployment) *(25 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

#### Node: Software Supply Chain & Component Inventory (SCA & SBOM) (`supply_chain_and_dependencies`)
- **URN**: `urn:intuitem:risk:req_node:appsec:supply_chain_and_dependencies`
- **Implementation Groups**: `custom_app`
- **Description**: Continuously scan open-source dependencies (SCA) and maintain an auditable Software Bill of Materials (SBOM).

##### Q52. `supply_chain_and_dependencies:q1`
- **URN**: `urn:intuitem:risk:req_node:appsec:supply_chain_and_dependencies:q1`
- **Question**: Is Software Composition Analysis (SCA) automated in the CI/CD pipeline to detect known vulnerabilities in open-source dependencies?
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Yes *(50 pts; compute_result: true)*
  - `c_planned`: Remediation planned / In progress (documented in backlog, pending deployment) *(25 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

##### Q53. `supply_chain_and_dependencies:q2`
- **URN**: `urn:intuitem:risk:req_node:appsec:supply_chain_and_dependencies:q2`
- **Question**: Is an accurate Software Bill of Materials (SBOM) maintained and audited for all released application artifacts?
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Yes *(50 pts; compute_result: true)*
  - `c_planned`: Remediation planned / In progress (documented in backlog, pending deployment) *(25 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

#### Node: Peer Code Review & Branch Protection (`code_review_and_ci_cd_integrity`)
- **URN**: `urn:intuitem:risk:req_node:appsec:code_review_and_ci_cd_integrity`
- **Implementation Groups**: `custom_app`
- **Description**: Enforce mandatory peer code reviews and protected branch policies before merging into deployment branches.

##### Q54. `code_review_and_ci_cd_integrity:q1`
- **URN**: `urn:intuitem:risk:req_node:appsec:code_review_and_ci_cd_integrity:q1`
- **Question**: Are mandatory peer code reviews enforced prior to merging changes into deployment branches?
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Yes *(50 pts; compute_result: true)*
  - `c_planned`: Remediation planned / In progress (documented in backlog, pending deployment) *(25 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

##### Q55. `code_review_and_ci_cd_integrity:q2`
- **URN**: `urn:intuitem:risk:req_node:appsec:code_review_and_ci_cd_integrity:q2`
- **Question**: Do repository branch protection rules block direct commits, force-pushes, and failing CI status checks on deployment branches?
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Yes *(50 pts; compute_result: true)*
  - `c_planned`: Remediation planned / In progress (documented in backlog, pending deployment) *(25 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

#### Node: Vendor Secure Development & Coding Guidelines (`vendor_secure_development`)
- **URN**: `urn:intuitem:risk:req_node:appsec:vendor_secure_development`
- **Implementation Groups**: `cots_app`
- **Description**: Verify that third-party COTS software vendors adhere to recognized secure coding standards and development guidelines.

##### Q56. `vendor_secure_development:q1`
- **URN**: `urn:intuitem:risk:req_node:appsec:vendor_secure_development:q1`
- **Question**: Does the third-party COTS software vendor adhere to recognized secure coding standards and software development security guidelines (e.g., OWASP, ISO/IEC 27034, NIST SSDF)?
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Yes *(100 pts; compute_result: true)*
  - `c_planned`: Remediation planned / In progress (documented in backlog, pending deployment) *(50 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

<a id="api_chapter"></a>
### API Security & Edge Protections (`api_chapter`)

*Protect public application interfaces and APIs with Cloudflare WAF and rate limiting, and restrict internal internet-exposed applications behind Azure App Proxy or corporate VPN.*

#### Node: Edge Network Protection, Cloudflare WAF & API Rate Limiting (`api_security_and_rate_limiting`)
- **URN**: `urn:intuitem:risk:req_node:appsec:api_security_and_rate_limiting`
- **Implementation Groups**: `internet_facing`
- **Description**: Route inbound HTTP/HTTPS traffic for public internet-facing applications through Cloudflare reverse proxy with Cloudflare WAF, anti-DDoS, and bot protection, and enforce API rate limiting and throttling controls. (Applicable to self-hosted public internet-facing apps; SaaS providers implicitly manage edge and rate limiting protections).

##### Q57. `api_security_and_rate_limiting:q1`
- **URN**: `urn:intuitem:risk:req_node:appsec:api_security_and_rate_limiting:q1`
- **Question**: Is inbound HTTP/HTTPS traffic routed through Cloudflare reverse proxy with Cloudflare WAF, anti-DDoS, and bot protection (with origin servers restricted to Cloudflare IPs)?
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Yes *(50 pts; compute_result: true)*
  - `c_planned`: Remediation planned / In progress (documented in backlog, pending deployment) *(25 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

##### Q58. `api_security_and_rate_limiting:q2`
- **URN**: `urn:intuitem:risk:req_node:appsec:api_security_and_rate_limiting:q2`
- **Question**: Are API rate limiting, throttling, and payload size quotas enforced to prevent scraping and resource exhaustion?
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Yes *(50 pts; compute_result: true)*
  - `c_planned`: Remediation planned / In progress (documented in backlog, pending deployment) *(25 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

#### Node: Remote & Contractor Access via Azure App Proxy or VPN / VDI (`internal_remote_access_proxy_vpn`)
- **URN**: `urn:intuitem:risk:req_node:appsec:internal_remote_access_proxy_vpn`
- **Implementation Groups**: `internal_internet_exposed`
- **Description**: Publish self-hosted applications accessed over the Internet by internal users (including work-from-home) and/or outsourced contractors (e.g. accounting, call centers) exclusively through Azure App Proxy (Microsoft Entra Application Proxy with pre-authentication & MFA/Conditional Access) or a corporate VPN / VDI, preventing direct unauthenticated Internet exposure of origin servers.

##### Q59. `internal_remote_access_proxy_vpn:q1`
- **URN**: `urn:intuitem:risk:req_node:appsec:internal_remote_access_proxy_vpn:q1`
- **Question**: Is external Internet access for remote/WFH internal users and/or outsourced contractors (e.g. accounting, call centers) restricted exclusively through Azure App Proxy (Entra ID pre-authentication + MFA/Conditional Access) or a corporate VPN / VDI, with no direct public exposure of the origin server?
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Yes *(100 pts; compute_result: true)*
  - `c_planned`: Remediation planned / In progress (documented in backlog, pending deployment) *(50 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

<a id="data_lifecycle_chapter"></a>
### Data Protection & Lifecycle Governance (`data_lifecycle_chapter`)

*Govern cross-organizational data transfers (DPAs), enforce non-production data protection, and mandate compliant data retention and destruction.*

#### Node: Control of External Data Exchange (`data_exchange`)
- **URN**: `urn:intuitem:risk:req_node:appsec:data_exchange`
- **Implementation Groups**: `custom_app`, `cots_app`
- **Description**: Govern external B2B data exchanges, API integrations, webhooks, and third-party data flows via formal data sharing and confidentiality agreements (DPA/DTA/NDA) for self-hosted applications (excluding B2C interactions, as customers do not receive data the same way B2B partners do).

##### Q60. `data_exchange:q1`
- **URN**: `urn:intuitem:risk:req_node:appsec:data_exchange:q1`
- **Question**: Does the application exchange data externally? (e.g., B2B transfers, automated API integrations, webhooks, or network communications with external partners, third-party vendors, or external services; Note: this excludes B2C interactions, as customers do not receive data the same way B2B partners do)
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: No *(100 pts; compute_result: true)*
  - `c2`: Yes *(0 pts)*

##### Q61. `data_exchange:q2`
- **URN**: `urn:intuitem:risk:req_node:appsec:data_exchange:q2`
- **Question**: Is there a data exchange contract with the appropriate confidentiality clauses? (e.g., formal Data Processing Agreement / DPA, Data Transfer Agreement / DTA, or NDA)
- **Type**: `unique_choice`
- **Depends On**: `data_exchange:q1` (any of: `c2`)
- **Choices**:
  - `c1`: Yes *(100 pts; compute_result: true)*
  - `c_planned`: Remediation planned / In progress (documented in backlog, pending deployment) *(50 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

#### Node: Non-Production Data Protection (`non_prod_data`)
- **URN**: `urn:intuitem:risk:req_node:appsec:non_prod_data`
- **Implementation Groups**: `custom_app`, `cots_app`
- **Description**: Enforce strict governance over the use of production customer data in non-production environments (development, staging, QA) and mandate data sanitization and post-test purging for self-hosted applications.

##### Q62. `non_prod_data:q1`
- **URN**: `urn:intuitem:risk:req_node:appsec:non_prod_data:q1`
- **Question**: Are real production data records, live customer databases, or personal data utilized in non-production environments? (e.g., development/staging environments or QA databases)
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: No - Synthetic, generated, or mock test data is used exclusively *(100 pts; compute_result: true)*
  - `c2`: Yes - Production data is copied or utilized for testing/staging *(0 pts)*

##### Q63. `non_prod_data:q2`
- **URN**: `urn:intuitem:risk:req_node:appsec:non_prod_data:q2`
- **Question**: How do you protect them? (Which sanitization or protection method is applied: cryptographic hashing, pseudonymisation, data masking / anonymization, or field-level encryption prior to ingestion)
- **Type**: `unique_choice`
- **Depends On**: `non_prod_data:q1` (any of: `c2`)
- **Choices**:
  - `c1`: No, no protection *(0 pts)*
  - `c2`: Hashing *(60 pts; compute_result: true)*
  - `c3`: Pseudonymisation *(60 pts; compute_result: true)*
  - `c4`: Encryption *(60 pts; compute_result: true)*
  - `c5`: Masking / Anonymization *(60 pts; compute_result: true)*

##### Q64. `non_prod_data:q3`
- **URN**: `urn:intuitem:risk:req_node:appsec:non_prod_data:q3`
- **Question**: Do you clean the prod data after use in non-prod? (e.g., securely purging, sanitizing, or deleting production data once testing or troubleshooting activities conclude in non-production environments)
- **Type**: `unique_choice`
- **Depends On**: `non_prod_data:q1` (any of: `c2`)
- **Choices**:
  - `c1`: Yes *(40 pts; compute_result: true)*
  - `c_planned`: Remediation planned / In progress (documented in backlog, pending deployment) *(20 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

#### Node: Compliant Data Destruction (`data_destruction`)
- **URN**: `urn:intuitem:risk:req_node:appsec:data_destruction`
- **Implementation Groups**: `custom_app`, `cots_app`
- **Description**: Enforce compliant data retention schedules, end-of-life purging, and certified cryptographic erasure for self-hosted applications.

##### Q65. `data_destruction:q1`
- **URN**: `urn:intuitem:risk:req_node:appsec:data_destruction:q1`
- **Question**: Is there a data destruction process for this application? (e.g., documented data retention schedule and end-of-life purging procedures for self-hosted systems)
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Yes *(50 pts; compute_result: true)*
  - `c_planned`: Remediation planned / In progress (documented in backlog, pending deployment) *(25 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

##### Q66. `data_destruction:q2`
- **URN**: `urn:intuitem:risk:req_node:appsec:data_destruction:q2`
- **Question**: Is the process compliant with the policy (responsibilities, methods, reporting)? (e.g., defined stakeholder roles, approved cryptographic erasure or disposal methods, and verification certificates)
- **Type**: `unique_choice`
- **Depends On**: `data_destruction:q1` (any of: `c1`)
- **Choices**:
  - `c1`: Yes *(50 pts; compute_result: true)*
  - `c_planned`: Remediation planned / In progress (documented in backlog, pending deployment) *(25 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

<a id="logging_chapter"></a>
### Security Logging & Monitoring (`logging_chapter`)

*Log security-relevant events, mask sensitive fields, and forward telemetry to a central SIEM.*

#### Node: Security Event Logging & Data Masking (`security_event_logging`)
- **URN**: `urn:intuitem:risk:req_node:appsec:security_event_logging`
- **Implementation Groups**: `infra`
- **Description**: Log authentication, authorization, and administrative events while systematically masking sensitive fields.

##### Q67. `security_event_logging:q1`
- **URN**: `urn:intuitem:risk:req_node:appsec:security_event_logging:q1`
- **Question**: Does the application log key security events (failed logins, privilege escalation, administrative changes, access to sensitive assets)?
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Yes *(50 pts; compute_result: true)*
  - `c_planned`: Remediation planned / In progress (documented in backlog, pending deployment) *(25 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

##### Q68. `security_event_logging:q2`
- **URN**: `urn:intuitem:risk:req_node:appsec:security_event_logging:q2`
- **Question**: Are sensitive data fields (passwords, payment cards, tokens, PII) systematically sanitized/masked from application, diagnostic, and error log outputs?
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Yes *(50 pts; compute_result: true)*
  - `c_planned`: Remediation planned / In progress (documented in backlog, pending deployment) *(25 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

#### Node: Centralized SIEM Forwarding & Security Alerting (`centralized_monitoring_and_alerting`)
- **URN**: `urn:intuitem:risk:req_node:appsec:centralized_monitoring_and_alerting`
- **Implementation Groups**: `infra`
- **Description**: Stream application logs in real-time to a centralized SIEM/SOC with anomaly detection and automated alerting.

##### Q69. `centralized_monitoring_and_alerting:q1`
- **URN**: `urn:intuitem:risk:req_node:appsec:centralized_monitoring_and_alerting:q1`
- **Question**: Are application logs forwarded in near-real-time to a central SIEM/SOC platform with alerting rules for suspicious activities?
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Yes *(100 pts; compute_result: true)*
  - `c_planned`: Remediation planned / In progress (documented in backlog, pending deployment) *(50 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

<a id="resilience_chapter"></a>
### Penetration Testing & Resilience (`resilience_chapter`)

*Perform independent penetration testing, enforce patch remediation SLAs, manage software patchability and obsolescence, and maintain disaster recovery readiness.*

#### Node: Penetration Testing & Vulnerability Remediation (`penetration_testing_and_vulnerability_management`)
- **URN**: `urn:intuitem:risk:req_node:appsec:penetration_testing_and_vulnerability_management`
- **Implementation Groups**: `internet_facing`
- **Description**: Conduct independent penetration tests at least annually or maintain an active bug bounty program on self-hosted applications and infrastructure. (Applicable to self-hosted apps; excluded for SaaS where penetration testing is under the choice and operational purview of the vendor).

##### Q70. `penetration_testing_and_vulnerability_management:q1`
- **URN**: `urn:intuitem:risk:req_node:appsec:penetration_testing_and_vulnerability_management:q1`
- **Question**: Is independent penetration testing conducted on the application and underlying infrastructure at least annually by qualified internal or external penetration testers, or is the application covered by an active bug bounty / vulnerability disclosure program (VDP)?
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Yes *(100 pts; compute_result: true)*
  - `c_planned`: Remediation planned – Process/SLA defined and scheduled for rollout *(50 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

#### Node: Backup Strategy & Disaster Recovery (`backup_and_disaster_recovery`)
- **URN**: `urn:intuitem:risk:req_node:appsec:backup_and_disaster_recovery`
- **Implementation Groups**: `infra`
- **Description**: Maintain automated encrypted backups and test restoration drills against documented RTO and RPO targets.

##### Q71. `backup_and_disaster_recovery:q1`
- **URN**: `urn:intuitem:risk:req_node:appsec:backup_and_disaster_recovery:q1`
- **Question**: Are automated and encrypted backups maintained for application state and databases?
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Yes *(50 pts; compute_result: true)*
  - `c_planned`: Remediation planned / In progress (documented in backlog, pending deployment) *(25 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

##### Q72. `backup_and_disaster_recovery:q2`
- **URN**: `urn:intuitem:risk:req_node:appsec:backup_and_disaster_recovery:q2`
- **Question**: Are backup restoration and disaster recovery drills tested at least annually against documented RTO/RPO targets?
- **Type**: `unique_choice`
- **Depends On**: `backup_and_disaster_recovery:q1` (any of: `c1`)
- **Choices**:
  - `c1`: Yes *(50 pts; compute_result: true)*
  - `c_planned`: Remediation planned – Process/SLA defined and scheduled for rollout *(25 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

#### Node: Operating System Patching & High Availability (`os_patching`)
- **URN**: `urn:intuitem:risk:req_node:appsec:os_patching`
- **Implementation Groups**: `infra`
- **Description**: Maintain operating system and platform patch hygiene within defined SLAs, and ensure system architecture allows no-downtime patching from a business perspective.

##### Q73. `os_patching:q1`
- **URN**: `urn:intuitem:risk:req_node:appsec:os_patching:q1`
- **Question**: Are operating system (OS) security patches, kernel updates, and host/container security updates applied automatically within formal SLAs? (e.g. Critical <= 14 days, High <= 30 days)
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Yes - OS patching is automatic *(50 pts; compute_result: true)*
  - `c_planned`: Remediation planned – Process/SLA defined and scheduled for rollout *(25 pts; compute_result: true)*
  - `c2`: No - OS patching is not automatic *(0 pts)*

##### Q74. `os_patching:q2`
- **URN**: `urn:intuitem:risk:req_node:appsec:os_patching:q2`
- **Question**: If OS patching is not automatic, is there a formal patching schedule compliant with requirements? (e.g. documented recurring maintenance windows adhering to Critical <= 14 days, High <= 30 days)
- **Type**: `unique_choice`
- **Depends On**: `os_patching:q1` (any of: `c2`)
- **Choices**:
  - `c1`: Yes *(50 pts; compute_result: true)*
  - `c_planned`: Remediation planned – Process/SLA defined and scheduled for rollout *(25 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

##### Q75. `os_patching:q3`
- **URN**: `urn:intuitem:risk:req_node:appsec:os_patching:q3`
- **Question**: Does the application and infrastructure architecture allow no-downtime patching from a business perspective? (e.g., high-availability clusters, rolling updates, or blue-green deployments preventing business downtime during maintenance)
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Yes *(50 pts; compute_result: true)*
  - `c_planned`: Remediation planned – Process/SLA defined and scheduled for rollout *(25 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

#### Node: COTS Deployment Hardening, Vendor Support & Patch SLAs (`cots_deployment_hardening`)
- **URN**: `urn:intuitem:risk:req_node:appsec:cots_deployment_hardening`
- **Implementation Groups**: `cots_app`
- **Description**: Enforce vendor hardening benchmarks, verify that COTS software actively receives vendor security patches (not End-of-Life / EOL), and deploy updates within strict patch SLAs.

##### Q76. `cots_deployment_hardening:q1`
- **URN**: `urn:intuitem:risk:req_node:appsec:cots_deployment_hardening:q1`
- **Question**: Are default vendor credentials changed, sample modules removed, and configuration hardened against vendor or CIS benchmarks?
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Yes *(40 pts; compute_result: true)*
  - `c_planned`: Remediation planned / In progress (documented in backlog, pending deployment) *(20 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

##### Q77. `cots_deployment_hardening:q2`
- **URN**: `urn:intuitem:risk:req_node:appsec:cots_deployment_hardening:q2`
- **Question**: Does the COTS software actively receive security patches and vulnerability updates from the vendor (under an active maintenance/support contract, not End-of-Life / EOL or End-of-Support / EOS)?
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Yes *(30 pts; compute_result: true)*
  - `c_planned`: Remediation planned / In progress (documented in backlog, pending deployment) *(15 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

##### Q78. `cots_deployment_hardening:q3`
- **URN**: `urn:intuitem:risk:req_node:appsec:cots_deployment_hardening:q3`
- **Question**: Are published vendor security patches, hotfixes, and critical vulnerability updates deployed within formal SLAs (Critical <= 14 days)?
- **Type**: `unique_choice`
- **Depends On**: `cots_deployment_hardening:q2` (any of: `c1`)
- **Choices**:
  - `c1`: Yes *(30 pts; compute_result: true)*
  - `c_planned`: Remediation planned / In progress (documented in backlog, pending deployment) *(15 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

#### Node: Software Patchability, Maintenance Capacity & Obsolescence Management (`software_patchability_and_obsolescence`)
- **URN**: `urn:intuitem:risk:req_node:appsec:software_patchability_and_obsolescence`
- **Implementation Groups**: `custom_app`, `cots_app`
- **Description**: Ensure application software components remain actively supported (not End-of-Life / obsolete), technically patchable without prohibitive refactoring, backed by dedicated team capacity to patch within SLAs, and governed by a proactive obsolescence roadmap.

##### Q79. `software_patchability_and_obsolescence:q1`
- **URN**: `urn:intuitem:risk:req_node:appsec:software_patchability_and_obsolescence:q1`
- **Question**: Are all core software components of the application (frameworks, programming language runtimes, libraries, databases, and middleware) on actively supported release versions (not End-of-Life / EOL, End-of-Support / EOS, or unmaintained)?
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Yes *(25 pts; compute_result: true)*
  - `c_planned`: Remediation planned – Process/SLA defined and scheduled for rollout *(12 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

##### Q80. `software_patchability_and_obsolescence:q2`
- **URN**: `urn:intuitem:risk:req_node:appsec:software_patchability_and_obsolescence:q2`
- **Question**: Is the software technically patchable and upgradable without prohibitive refactoring or breaking changes? (e.g., repeatable build/deployment pipeline, non-production test environment and regression testing, no blocking custom forks or unmaintained legacy dependencies)
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Yes *(25 pts; compute_result: true)*
  - `c_planned`: Remediation planned – Process/SLA defined and scheduled for rollout *(12 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

##### Q81. `software_patchability_and_obsolescence:q3`
- **URN**: `urn:intuitem:risk:req_node:appsec:software_patchability_and_obsolescence:q3`
- **Question**: Does the product and engineering team have dedicated capacity, budget, and backlog prioritization allocated to apply security patches and dependency upgrades within formal SLAs (Critical <= 14 days, High <= 30 days)?
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Yes *(25 pts; compute_result: true)*
  - `c_planned`: Remediation planned – Process/SLA defined and scheduled for rollout *(12 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

##### Q82. `software_patchability_and_obsolescence:q4`
- **URN**: `urn:intuitem:risk:req_node:appsec:software_patchability_and_obsolescence:q4`
- **Question**: Is software obsolescence tracked against vendor or community End-of-Life (EOL) dates with a funded upgrade, migration, or decommissioning roadmap initiated ahead of End-of-Support?
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Yes *(25 pts; compute_result: true)*
  - `c_planned`: Remediation planned – Process/SLA defined and scheduled for rollout *(12 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

<a id="saas_chapter"></a>
### SaaS Requirements & Vendor Security Exhibit (`saas_chapter`)

*Baseline contractual security requirements applicable to all SaaS providers processing customer data (Security Schedule / Exhibit).*

#### Node: SaaS Contract & Third-Party Assurance Certification (`saas_contract_compliance`)
- **URN**: `urn:intuitem:risk:req_node:appsec:saas_contract_compliance`
- **Implementation Groups**: `saas_app`
- **Description**: Ensure a signed Master Services Agreement (MSA) and binding Security Exhibit govern the SaaS service, and verify vendor third-party security certifications (ISO/IEC 27001, SOC 2 Type II).

##### Q83. `saas_contract_compliance:q1`
- **URN**: `urn:intuitem:risk:req_node:appsec:saas_contract_compliance:q1`
- **Question**: Is there a signed SaaS contract and binding Security Schedule? (e.g., legally executed Master Services Agreement / MSA and Security Exhibit with the provider)
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Yes *(100 pts; compute_result: true)*
  - `c_planned`: In negotiation / Remediation planned (tracked with vendor, target ETA) *(50 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

##### Q84. `saas_contract_compliance:q2`
- **URN**: `urn:intuitem:risk:req_node:appsec:saas_contract_compliance:q2`
- **Question**: Is the SaaS vendor ISO/IEC 27001 or SOC 2 Type II certified?
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Yes - The SaaS vendor holds an active ISO/IEC 27001 certification or SOC 2 Type II report
  - `c2`: No - The SaaS vendor is not ISO/IEC 27001 or SOC 2 Type II certified

##### Q85. `saas_contract_compliance:q3`
- **URN**: `urn:intuitem:risk:req_node:appsec:saas_contract_compliance:q3`
- **Question**: Can you answer the Uncertified SaaS Vendor Track (detailed vendor security assessment: ISMS, awareness, workstation/mobile security, network isolation, secure development, penetration testing, physical security, and subcontractor governance), or does somebody else have to?
- **Type**: `unique_choice`
- **Depends On**: `saas_contract_compliance:q2` (any of: `c2`)
- **Choices**:
  - `c1`: I can answer this track *(selects IG: saas_uncertified)*
  - `c2`: Somebody else has to answer this track

##### Q86. `saas_contract_compliance:q3_delegate`
- **URN**: `urn:intuitem:risk:req_node:appsec:saas_contract_compliance:q3_delegate`
- **Question**: Uncertified SaaS Vendor Track: please specify who can answer (name, email address, or team):
- **Type**: `text`
- **Depends On**: `saas_contract_compliance:q3` (any of: `c2`)

#### Node: Security Governance & Policy (`saas_governance_and_policy`)
- **URN**: `urn:intuitem:risk:req_node:appsec:saas_governance_and_policy`
- **Implementation Groups**: `saas_uncertified`
- **Description**: Maintain an ISO 27001-based security policy, an active ISMS, and conduct annual risk analyses and policy updates.

##### Q87. `saas_governance_and_policy:q1`
- **URN**: `urn:intuitem:risk:req_node:appsec:saas_governance_and_policy:q1`
- **Question**: Does the contract require the provider to maintain an Information Security Policy based on a recognized framework (such as ISO 27001), updated at least annually?
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Yes *(50 pts; compute_result: true)*
  - `c_planned`: In negotiation / Remediation planned (tracked with vendor, target ETA) *(25 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

##### Q88. `saas_governance_and_policy:q2`
- **URN**: `urn:intuitem:risk:req_node:appsec:saas_governance_and_policy:q2`
- **Question**: Does the contract require the provider to maintain an active Information Security Management System (ISMS) and perform risk analyses at least annually?
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Yes *(50 pts; compute_result: true)*
  - `c_planned`: In negotiation / Remediation planned (tracked with vendor, target ETA) *(25 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

#### Node: Confidentiality & Data Protection (`saas_confidentiality_and_data_protection`)
- **URN**: `urn:intuitem:risk:req_node:appsec:saas_confidentiality_and_data_protection`
- **Implementation Groups**: `saas_app`
- **Description**: Enforce vendor personnel confidentiality (NDAs), customer data access controls, and data encryption mandated in the contract (in transit and at rest).

##### Q89. `saas_confidentiality_and_data_protection:q1`
- **URN**: `urn:intuitem:risk:req_node:appsec:saas_confidentiality_and_data_protection:q1`
- **Question**: Does the contract require vendor personnel to sign confidentiality agreements (NDAs) and restrict access to customer data (e.g. requiring client approval before vendor support or engineering can access tenant data)?
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Yes *(50 pts; compute_result: true)*
  - `c_planned`: In negotiation / Remediation planned (tracked with vendor, target ETA) *(25 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

##### Q90. `saas_confidentiality_and_data_protection:q2`
- **URN**: `urn:intuitem:risk:req_node:appsec:saas_confidentiality_and_data_protection:q2`
- **Question**: Does the contract mandate data encryption for all customer data, both in transit (TLS 1.2+ / HTTPS) and at rest (e.g. AES-256)?
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Yes *(50 pts; compute_result: true)*
  - `c_planned`: In negotiation / Remediation planned (tracked with vendor, target ETA) *(25 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

#### Node: Security Awareness & Training (`saas_security_awareness`)
- **URN**: `urn:intuitem:risk:req_node:appsec:saas_security_awareness`
- **Implementation Groups**: `saas_uncertified`
- **Description**: Conduct annual cybersecurity training for all personnel, covering risks, data breaches, and incident escalation procedures.

##### Q91. `saas_security_awareness:q1`
- **URN**: `urn:intuitem:risk:req_node:appsec:saas_security_awareness:q1`
- **Question**: Does the contract require vendor personnel to be trained and sensitized to cybersecurity risks, data breaches, and non-compliance consequences at least annually?
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Yes *(50 pts; compute_result: true)*
  - `c_planned`: In negotiation / Remediation planned (tracked with vendor, target ETA) *(25 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

##### Q92. `saas_security_awareness:q2`
- **URN**: `urn:intuitem:risk:req_node:appsec:saas_security_awareness:q2`
- **Question**: Does the contract require formal security incident reporting procedures to be disseminated and maintained accessible to all staff?
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Yes *(50 pts; compute_result: true)*
  - `c_planned`: In negotiation / Remediation planned (tracked with vendor, target ETA) *(25 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

#### Node: Identity & Access Management (`saas_iam`)
- **URN**: `urn:intuitem:risk:req_node:appsec:saas_iam`
- **Implementation Groups**: `saas_app`
- **Description**: Enforce Multi-Factor Authentication (MFA) for administrative and privileged access to the SaaS management console and tenant platform.

##### Q93. `saas_iam:q1`
- **URN**: `urn:intuitem:risk:req_node:appsec:saas_iam:q1`
- **Question**: Even when enterprise SSO is enabled, do local root, tenant-admin, and break-glass accounts on the SaaS management console strictly enforce Multi-Factor Authentication (MFA) independently of SSO?
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Yes *(100 pts; compute_result: true)*
  - `c_planned`: In negotiation / Remediation planned (tracked with vendor, target ETA) *(50 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

#### Node: Privilege Governance, IGA & Access Recertifications (`saas_entitlements_and_privileges`)
- **URN**: `urn:intuitem:risk:req_node:appsec:saas_entitlements_and_privileges`
- **Implementation Groups**: `saas_uncertified`
- **Description**: Apply least privilege, restrict administrator rights, and conduct periodic access reviews for provider personnel accessing tenant infrastructure.

##### Q94. `saas_entitlements_and_privileges:q1`
- **URN**: `urn:intuitem:risk:req_node:appsec:saas_entitlements_and_privileges:q1`
- **Question**: Does the contract require the provider to apply least privilege and Role-Based Access Control (RBAC), restricting admin rights and maintaining an inventory of privileged accounts across its internal personnel?
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Yes *(50 pts; compute_result: true)*
  - `c_planned`: In negotiation / Remediation planned (tracked with vendor, target ETA) *(25 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

##### Q95. `saas_entitlements_and_privileges:q2`
- **URN**: `urn:intuitem:risk:req_node:appsec:saas_entitlements_and_privileges:q2`
- **Question**: Does the contract require the provider to conduct periodic access reviews and recertifications of its internal personnel granted privileged or operational access to tenant data and infrastructure?
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Yes *(50 pts; compute_result: true)*
  - `c_planned`: In negotiation / Remediation planned (tracked with vendor, target ETA) *(25 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

#### Node: Security Logging & SIEM Telemetry Export (`saas_logging_and_incidents`)
- **URN**: `urn:intuitem:risk:req_node:appsec:saas_logging_and_incidents`
- **Implementation Groups**: `saas_uncertified`
- **Description**: Log user and admin actions, ensure log tamper-resistance, continuously monitor security events, and export audit telemetry to the client SIEM.

##### Q96. `saas_logging_and_incidents:q1`
- **URN**: `urn:intuitem:risk:req_node:appsec:saas_logging_and_incidents:q1`
- **Question**: Does the contract require the SaaS solution to record tamper-resistant logs of logins, logouts, access, and administrative actions, with continuous monitoring and audit telemetry export into the client SIEM?
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Yes *(100 pts; compute_result: true)*
  - `c_planned`: In negotiation / Remediation planned (tracked with vendor, target ETA) *(50 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

#### Node: Workstation & Endpoint Security (`saas_workstation_security`)
- **URN**: `urn:intuitem:risk:req_node:appsec:saas_workstation_security`
- **Implementation Groups**: `saas_uncertified`
- **Description**: Enforce auto-lock, local firewalls, EDR/antivirus, secure system configuration, vulnerability/patch management, full-disk encryption, and lost equipment procedures.

##### Q97. `saas_workstation_security:q1`
- **URN**: `urn:intuitem:risk:req_node:appsec:saas_workstation_security:q1`
- **Question**: Does the contract require provider workstations to be protected by session auto-lock after inactivity, active local firewalls, hardened configurations, and updated EDR/antivirus?
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Yes *(50 pts; compute_result: true)*
  - `c_planned`: In negotiation / Remediation planned (tracked with vendor, target ETA) *(25 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

##### Q98. `saas_workstation_security:q2`
- **URN**: `urn:intuitem:risk:req_node:appsec:saas_workstation_security:q2`
- **Question**: Does the contract require all workstations and removable media to be fully encrypted, governed by patch management and a formal lost/compromised equipment procedure?
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Yes *(50 pts; compute_result: true)*
  - `c_planned`: In negotiation / Remediation planned (tracked with vendor, target ETA) *(25 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

#### Node: Mobile Device Security (`saas_mobile_security`)
- **URN**: `urn:intuitem:risk:req_node:appsec:saas_mobile_security`
- **Implementation Groups**: `saas_uncertified`
- **Description**: Govern mobile devices via a formal policy, MDM solution, remote wipe capability, mobile data encryption, and controlled synchronization.

##### Q99. `saas_mobile_security:q1`
- **URN**: `urn:intuitem:risk:req_node:appsec:saas_mobile_security:q1`
- **Question**: Does the contract require mobile devices accessing the service to be governed by a formal MDM policy with mandatory device encryption, remote wipe capabilities, and controlled data synchronization?
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Yes *(100 pts; compute_result: true)*
  - `c_planned`: In negotiation / Remediation planned (tracked with vendor, target ETA) *(50 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

#### Node: Network Security & Traffic Control (`saas_network_security`)
- **URN**: `urn:intuitem:risk:req_node:appsec:saas_network_security`
- **Implementation Groups**: `saas_uncertified`
- **Description**: Enforce formalized network security policy, control inbound/outbound traffic, secure Wi-Fi, and protect remote access connections.

##### Q100. `saas_network_security:q1`
- **URN**: `urn:intuitem:risk:req_node:appsec:saas_network_security:q1`
- **Question**: Does the contract require the provider to enforce a formal network security policy with strict ingress/egress filtering, anti-DDoS and WAF protections (e.g. Cloudflare, or competitor services such as AWS WAF & Shield, Google Cloud Armor, Azure WAF, Akamai, Fastly, Imperva), secure Wi-Fi, and protected remote access (VPN/ZTNA)?
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Yes *(100 pts; compute_result: true)*
  - `c_planned`: In negotiation / Remediation planned (tracked with vendor, target ETA) *(50 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

#### Node: Environment Security & Tenant Isolation (`saas_environment_isolation`)
- **URN**: `urn:intuitem:risk:req_node:appsec:saas_environment_isolation`
- **Implementation Groups**: `saas_uncertified`
- **Description**: Ensure multi-tenant environment isolation, logical data segregation, and network traffic filtering.

##### Q101. `saas_environment_isolation:q1`
- **URN**: `urn:intuitem:risk:req_node:appsec:saas_environment_isolation:q1`
- **Question**: Does the contract require the SaaS architecture to enforce robust logical or physical client environment isolation, traffic filtering, and antimalware defenses?
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Yes *(100 pts; compute_result: true)*
  - `c_planned`: In negotiation / Remediation planned (tracked with vendor, target ETA) *(50 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

#### Node: Development Security & Secure SDLC (`saas_secure_development`)
- **URN**: `urn:intuitem:risk:req_node:appsec:saas_secure_development`
- **Implementation Groups**: `saas_uncertified`
- **Description**: Manage source code in secure repositories, mandate peer code reviews, separate dev/test/prod, and enforce secure SDLC and supply chain gates.

##### Q102. `saas_secure_development:q1`
- **URN**: `urn:intuitem:risk:req_node:appsec:saas_secure_development:q1`
- **Question**: Does the contract require source code to be stored in secure repositories with mandatory peer reviews and strict segregation between development, test, and production environments?
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Yes *(50 pts; compute_result: true)*
  - `c_planned`: In negotiation / Remediation planned (tracked with vendor, target ETA) *(25 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

##### Q103. `saas_secure_development:q2`
- **URN**: `urn:intuitem:risk:req_node:appsec:saas_secure_development:q2`
- **Question**: Does the contract mandate that the provider adheres to formal secure SDLC standards (e.g., OWASP SAMM, ISO/IEC 27034), with mandatory developer secure coding training, automated pipeline security gates (SAST/SCA), and software supply chain integrity controls?
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Yes *(50 pts; compute_result: true)*
  - `c_planned`: In negotiation / Remediation planned (tracked with vendor, target ETA) *(25 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

#### Node: Web Service & Admin Interface Hardening (`saas_web_app_security`)
- **URN**: `urn:intuitem:risk:req_node:appsec:saas_web_app_security`
- **Implementation Groups**: `saas_uncertified`
- **Description**: Restrict exposed network ports and web services to the strict minimum and enforce strict access controls on administrative interfaces.

##### Q104. `saas_web_app_security:q1`
- **URN**: `urn:intuitem:risk:req_node:appsec:saas_web_app_security:q1`
- **Question**: Does the contract require exposed network ports and web services to be restricted to the strict minimum, with administrative interfaces segregated and strictly access-controlled?
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Yes *(100 pts; compute_result: true)*
  - `c_planned`: In negotiation / Remediation planned (tracked with vendor, target ETA) *(50 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

#### Node: SaaS Contractual Vulnerability Remediation SLAs (`saas_vulnerability_remediation_sla`)
- **URN**: `urn:intuitem:risk:req_node:appsec:saas_vulnerability_remediation_sla`
- **Implementation Groups**: `saas_uncertified`
- **Description**: Enforce contractually binding vulnerability remediation SLAs for security flaws discovered in the SaaS platform.

##### Q105. `saas_vulnerability_remediation_sla:q1`
- **URN**: `urn:intuitem:risk:req_node:appsec:saas_vulnerability_remediation_sla:q1`
- **Question**: Does the SaaS contract commit the provider to formal vulnerability remediation SLAs (e.g. Critical within 7 days, High within 30 days)?
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Yes *(100 pts; compute_result: true)*
  - `c_planned`: In negotiation / Remediation planned (tracked with vendor, target ETA) *(50 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

#### Node: Data Hosting, European Residency & GDPR Compliance (`saas_data_hosting_and_residency`)
- **URN**: `urn:intuitem:risk:req_node:appsec:saas_data_hosting_and_residency`
- **Implementation Groups**: `saas_app`
- **Description**: Host data primarily within the European Union (EU) or European Economic Area (EEA) and ensure comprehensive contractual GDPR compliance under Article 28.

##### Q106. `saas_data_hosting_and_residency:q1`
- **URN**: `urn:intuitem:risk:req_node:appsec:saas_data_hosting_and_residency:q1`
- **Question**: Does the contract mandate that all customer data (including primary databases, processing pipelines, and backups) be hosted primarily within the European Union (EU) or European Economic Area (EEA)?
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Yes *(20 pts; compute_result: true)*
  - `c_planned`: In negotiation / Remediation planned (tracked with vendor, target ETA) *(10 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

##### Q107. `saas_data_hosting_and_residency:q2`
- **URN**: `urn:intuitem:risk:req_node:appsec:saas_data_hosting_and_residency:q2`
- **Question**: Is a formal Data Processing Agreement (DPA) executed with the vendor that incorporates all mandatory GDPR Article 28 clauses (processing only on documented instructions, personnel confidentiality commitments, and statutory security measures)?
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Yes *(20 pts; compute_result: true)*
  - `c_planned`: In negotiation / Remediation planned (tracked with vendor, target ETA) *(10 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

##### Q108. `saas_data_hosting_and_residency:q3`
- **URN**: `urn:intuitem:risk:req_node:appsec:saas_data_hosting_and_residency:q3`
- **Question**: Does the contract mandate prior written authorization or advance notice before engaging or replacing sub-processors, granting the customer a legally enforceable right to object or terminate?
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Yes *(20 pts; compute_result: true)*
  - `c_planned`: In negotiation / Remediation planned (tracked with vendor, target ETA) *(10 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

##### Q109. `saas_data_hosting_and_residency:q4`
- **URN**: `urn:intuitem:risk:req_node:appsec:saas_data_hosting_and_residency:q4`
- **Question**: Does the contract or DPA establish a binding obligation for the vendor to notify the customer without undue delay (within 24 to 48 hours maximum) following the discovery of any suspected or confirmed security incident or personal data breach?
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Yes *(20 pts; compute_result: true)*
  - `c_planned`: In negotiation / Remediation planned (tracked with vendor, target ETA) *(10 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

##### Q110. `saas_data_hosting_and_residency:q5`
- **URN**: `urn:intuitem:risk:req_node:appsec:saas_data_hosting_and_residency:q5`
- **Question**: Does the vendor provide technical mechanisms or contractual commitments to assist the customer in fulfilling Data Subject Rights (access, rectification, erasure, portability) and ensure complete data deletion or return upon contract termination?
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Yes *(20 pts; compute_result: true)*
  - `c_planned`: In negotiation / Remediation planned (tracked with vendor, target ETA) *(10 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

#### Node: Physical & Environmental Security (`saas_physical_security`)
- **URN**: `urn:intuitem:risk:req_node:appsec:saas_physical_security`
- **Implementation Groups**: `saas_uncertified`
- **Description**: Control physical access to premises, protect sensitive zones, retain access traces, protect IT equipment, and regularly review authorizations.

##### Q111. `saas_physical_security:q1`
- **URN**: `urn:intuitem:risk:req_node:appsec:saas_physical_security:q1`
- **Question**: Does the contract require provider facilities and datacenters to be secured with badge access controls, sensitive zone restrictions, trace logging, and regular physical access reviews?
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Yes *(100 pts; compute_result: true)*
  - `c_planned`: In negotiation / Remediation planned (tracked with vendor, target ETA) *(50 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

#### Node: Backup & Business Continuity (`saas_backup_and_business_continuity`)
- **URN**: `urn:intuitem:risk:req_node:appsec:saas_backup_and_business_continuity`
- **Implementation Groups**: `saas_uncertified`
- **Description**: Maintain regular backups with verified restore tests, immutable/encrypted storage, documented and annually tested BCP/DRP plans, and defined RTO/RPO.

##### Q112. `saas_backup_and_business_continuity:q1`
- **URN**: `urn:intuitem:risk:req_node:appsec:saas_backup_and_business_continuity:q1`
- **Question**: Does the contract require automated backups to be encrypted, immutable, and verified through regular documented restoration tests?
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Yes *(50 pts; compute_result: true)*
  - `c_planned`: In negotiation / Remediation planned (tracked with vendor, target ETA) *(25 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

##### Q113. `saas_backup_and_business_continuity:q2`
- **URN**: `urn:intuitem:risk:req_node:appsec:saas_backup_and_business_continuity:q2`
- **Question**: Does the contract require the provider to maintain documented BCP/DRP plans tested at least annually, with contractually defined RTO and RPO targets?
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Yes *(50 pts; compute_result: true)*
  - `c_planned`: In negotiation / Remediation planned (tracked with vendor, target ETA) *(25 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

#### Node: Subcontractor, Sub-Processor & AI Data Governance (`saas_subcontractor_management`)
- **URN**: `urn:intuitem:risk:req_node:appsec:saas_subcontractor_management`
- **Implementation Groups**: `saas_uncertified`
- **Description**: Select subcontractors with sufficient security guarantees, provide prior notice of sub-processor changes with a right to object, prohibit unauthorized AI model training on customer data, and preserve full vendor liability.

##### Q114. `saas_subcontractor_management:q1`
- **URN**: `urn:intuitem:risk:req_node:appsec:saas_subcontractor_management:q1`
- **Question**: Does the contract require the vendor to perform formal security due diligence on subcontractors, enforce back-to-back security clauses, and assume full liability for all downstream subcontractors?
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Yes *(50 pts; compute_result: true)*
  - `c_planned`: In negotiation / Remediation planned (tracked with vendor, target ETA) *(25 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

##### Q115. `saas_subcontractor_management:q2`
- **URN**: `urn:intuitem:risk:req_node:appsec:saas_subcontractor_management:q2`
- **Question**: Does the contract explicitly prohibit the provider and its sub-processors from using customer data to train or fine-tune AI/ML models without prior written customer authorization?
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Yes *(50 pts; compute_result: true)*
  - `c_planned`: In negotiation / Remediation planned (tracked with vendor, target ETA) *(25 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

#### Node: Audit Rights, Penetration Testing & Compliance Verification (`saas_audit_and_compliance`)
- **URN**: `urn:intuitem:risk:req_node:appsec:saas_audit_and_compliance`
- **Implementation Groups**: `saas_app`
- **Description**: Verify SaaS contractual right to audit and independent penetration testing governance.

##### Q116. `saas_audit_and_compliance:q1`
- **URN**: `urn:intuitem:risk:req_node:appsec:saas_audit_and_compliance:q1`
- **Question**: Does the contract legally grant the client (or an authorized independent third party) the right to audit the provider and obtain compliance evidence to verify adherence to contractual security obligations?
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Yes *(50 pts; compute_result: true)*
  - `c_planned`: In negotiation / Remediation planned (tracked with vendor, target ETA) *(25 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

##### Q117. `saas_audit_and_compliance:q2`
- **URN**: `urn:intuitem:risk:req_node:appsec:saas_audit_and_compliance:q2`
- **Question**: How is independent penetration testing governed and performed on the SaaS platform?
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: We are allowed to pentest (SaaS contract authorizes customer-led penetration testing) *(50 pts; compute_result: true)*
  - `c2`: The SaaS vendor does the pentest (contract mandates that the vendor undergoes annual independent penetration tests and provides audit reports/attestations) *(50 pts; compute_result: true)*
  - `c3`: They refuse (the SaaS vendor refuses penetration testing and provides no reports) *(0 pts)*

#### Node: PCI DSS Payment Security (`saas_pci_dss`)
- **URN**: `urn:intuitem:risk:req_node:appsec:saas_pci_dss`
- **Implementation Groups**: `saas_app`
- **Description**: Maintain PCI DSS certification for in-scope payment environments, provide annual AOCs, implement dedicated cardholder incident procedures, and immediately notify payment incidents.

##### Q118. `saas_pci_dss:q1`
- **URN**: `urn:intuitem:risk:req_node:appsec:saas_pci_dss:q1`
- **Question**: Is the application or service in scope for PCI DSS? (e.g., processes, stores, or transmits cardholder data, connects to the Cardholder Data Environment, or can impact the security of the CDE)
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: No - Out of scope / Not applicable *(100 pts; compute_result: true)*
  - `c2`: Yes - In scope for PCI DSS *(0 pts)*

##### Q119. `saas_pci_dss:q2`
- **URN**: `urn:intuitem:risk:req_node:appsec:saas_pci_dss:q2`
- **Question**: If in scope for PCI DSS, is the SaaS vendor PCI DSS certified (with a valid annual Attestation of Compliance / AOC covering the service)?
- **Type**: `unique_choice`
- **Depends On**: `saas_pci_dss:q1` (any of: `c2`)
- **Choices**:
  - `c1`: Yes *(50 pts; compute_result: true)*
  - `c_planned`: In negotiation / Remediation planned (tracked with vendor, target ETA) *(25 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

##### Q120. `saas_pci_dss:q3`
- **URN**: `urn:intuitem:risk:req_node:appsec:saas_pci_dss:q3`
- **Question**: If in scope for PCI DSS, does the contract require the provider to maintain active PCI DSS certification, provide an annual AOC, and enforce dedicated payment incident procedures with immediate notification?
- **Type**: `unique_choice`
- **Depends On**: `saas_pci_dss:q1` (any of: `c2`)
- **Choices**:
  - `c1`: Yes *(50 pts; compute_result: true)*
  - `c_planned`: In negotiation / Remediation planned (tracked with vendor, target ETA) *(25 pts; compute_result: true)*
  - `c2`: No *(0 pts)*

#### Node: Non-Conformity Management & Contractual Remedies (`saas_non_conformity_remediation`)
- **URN**: `urn:intuitem:risk:req_node:appsec:saas_non_conformity_remediation`
- **Implementation Groups**: `saas_app`
- **Description**: Implement corrective actions for breaches, deliver documented remediation plans, establish compensatory controls, and grant rights of access suspension or contract termination for severe breaches.

##### Q121. `saas_non_conformity_remediation:q1`
- **URN**: `urn:intuitem:risk:req_node:appsec:saas_non_conformity_remediation:q1`
- **Question**: Does the contract mandate formal remediation plans and compensatory measures for identified security gaps, with explicit rights to suspend access or terminate for repeated breaches?
- **Type**: `unique_choice`
- **Choices**:
  - `c1`: Yes *(100 pts; compute_result: true)*
  - `c_planned`: In negotiation / Remediation planned (tracked with vendor, target ETA) *(50 pts; compute_result: true)*
  - `c2`: No *(0 pts)*
