#!/usr/bin/env python3
"""Main entrypoint for CISO Assistant orchestration and example applications manager.

Provides an interactive menu and CLI tool to manage CISO Assistant example applications,
simulate questionnaire responses, evaluate dynamic risk scenarios, synchronize controls,
and inspect deployment status across the live instance.

Usage:
    Web UI:
        python3 main.py --web
        python3 main.py --web --web-port 8080 --web-open
        python3 web_app.py

    Interactive menu:
        python3 main.py

    CLI commands:
        python3 main.py --status
        python3 main.py --create-domain "Finance Operations"
        python3 main.py --create-domain "Core Banking" --description "Core banking systems" --parent-domain "Finance Operations"
        python3 main.py --list-domains
        python3 main.py --create all
        python3 main.py --create app_secure_core
        python3 main.py --create app_secure_core --domain "Finance Operations"
        python3 main.py --create-audit "App-Audit-Demo" --domain "Finance Operations"
        python3 main.py --link-controls all
        python3 main.py --link-controls app_secure_core
        python3 main.py --remove all --yes
        python3 main.py --provision-nis2
        python3 main.py --status-nis2
        python3 main.py --offline
        python3 main.py --pipeline
"""

import argparse
import os
import sys
import time
from pathlib import Path

from classes import utils
from classes.examples_manager import (
    EXAMPLE_FOLDER_NAME,
    FRAMEWORK_CATALOG,
    ExamplesManager,
)
from classes.organization.domain import Domain, DomainDict, criticality_mapping
from tests.test_application_scenarios import ApplicationRiskSimulator


def print_banner(target_folder: str = EXAMPLE_FOLDER_NAME):
    """Display header banner."""
    print("=" * 80)
    print("           CISO ASSISTANT - EXAMPLE APPLICATIONS MANAGER")
    print(f" Target Instance: {utils.BASE_URL}")
    print(f" Target Folder:   {target_folder}")
    print("=" * 80)


def print_status_table(status_list):
    """Print formatted deployment summary table and resource breakdown."""
    sep = "-" * 187
    print("\n" + sep)
    print(f"{'#':<3} | {'Application Name':<25} | {'Domain':<16} | {'Status':<24} | {'App Created':<11} | {'Audit Answered':<15} | {'Risks Created':<13} | {'Controls':<8} | {'Linked':<8} | {'TPRM':<5} | {'User':<18} | {'Findings':<8}")
    print(sep)
    for idx, item in enumerate(status_list, start=1):
        name_str = item["name"]
        if len(name_str) > 25:
            name_str = name_str[:22] + "..."

        domain_str = item.get("domain_name") or item.get("domain") or item.get("folder_name") or ("Examples" if item.get("exists") else "-")
        if not item.get("exists") and not item.get("domain_name") and not item.get("domain"):
            domain_str = "-"
        if len(domain_str) > 16:
            domain_str = domain_str[:13] + "..."

        status_str = item.get("lifecycle_status") or item.get("status") or ("DEPLOYED" if item.get("exists") else "NOT CREATED")
        if len(status_str) > 24:
            status_str = status_str[:21] + "..."
        app_str = "YES" if (item.get("app_created") or item.get("exists")) else "NO"

        if not item.get("exists"):
            audit_str = "-"
            risks_str = "-"
            ctrl_count = "-"
            linked_str = "-"
            findings_str = "-"
        else:
            tot = item.get("total_requirements_count", 0)
            ans = item.get("answered_requirements_count", 0)
            if not item.get("compliance_assessment_id"):
                audit_str = "NO"
            elif tot > 0:
                if ans >= tot:
                    audit_str = f"YES ({ans}/{tot})"
                elif ans > 0:
                    audit_str = f"PARTIAL ({ans}/{tot})"
                else:
                    audit_str = f"NO ({ans}/{tot})"
            else:
                audit_str = "YES" if item.get("audit_answered") else "NO"

            sc_count = item.get("risk_scenarios_count", 0)
            if sc_count > 0:
                risks_str = f"YES ({sc_count})"
            elif item.get("risk_assessment_id"):
                risks_str = "NO (0)"
            else:
                risks_str = "NO"

            ctrl_count = str(item.get("applied_controls_count", 0))
            linked_str = f"{item.get('existing_controls_linked', 0)}/{item.get('planned_controls_linked', 0)}"
            findings_str = str(item.get("findings_count", 0))

        tprm_str = "YES" if item.get("entity_id") else "NO"
        user_str = item.get("user_email") or "-"
        if len(user_str) > 18:
            user_str = user_str[:15] + "..."

        print(f"{idx:<3} | {name_str:<25} | {domain_str:<16} | {status_str:<24} | {app_str:<11} | {audit_str:<15} | {risks_str:<13} | {ctrl_count:<8} | {linked_str:<8} | {tprm_str:<5} | {user_str:<18} | {findings_str:<8}")
    print(sep)

    # Detailed view
    deployed = [s for s in status_list if s.get("exists")]
    if deployed:
        print("\nDeployed Resources Breakdown:")
        for s in deployed:
            print(f"\n  * {s['name']}:")
            dom_disp = s.get('domain_name') or s.get('domain') or s.get('folder_name') or 'Examples'
            dom_id_disp = f" (ID: {s['domain_id']})" if s.get('domain_id') else ""
            print(f"    - Domain:                   {dom_disp}{dom_id_disp}")
            fw_disp = s.get('framework_name') or 'Multi-level DPP'
            fw_ref_disp = f" ({s['framework_ref']})" if s.get('framework_ref') else ""
            print(f"    - Framework:                {fw_disp}{fw_ref_disp}")
            print(f"    - Lifecycle Status:         {s.get('lifecycle_status') or 'UNKNOWN'}")
            print(f"    - App Created:              {'YES' if (s.get('app_created') or s.get('exists')) else 'NO'}")
            tot = s.get("total_requirements_count", 0)
            ans = s.get("answered_requirements_count", 0)
            if tot > 0:
                is_complete = (ans >= tot) or s.get("compliance_status") == "completed"
                status_label = "YES" if is_complete else ("PARTIAL" if ans > 0 else "NO")
                print(f"    - Audit Answered:           {status_label} ({ans}/{tot} requirements answered, {s.get('audit_completion_pct', 0)}% complete)")
            else:
                print(f"    - Audit Answered:           {'YES' if s.get('audit_answered') else 'NO'}")
            print(f"    - Risks Created:            {'YES (' + str(s.get('risk_scenarios_count', 0)) + ' scenarios)' if s.get('risks_created') else 'NO'}")
            print(f"    - TPRM External Entity ID:  {s.get('entity_id') or 'None'}")
            print(f"    - TPRM Assessment ID:       {s.get('entity_assessment_id') or 'None'}")
            print(f"    - TPRM Conclusion:          {s.get('tprm_conclusion') or 'None'}")
            print(f"    - Representative User:      {s.get('user_email') or 'None'} (User ID: {s.get('user_id') or 'None'})")
            print(f"    - Perimeter ID:             {s.get('perimeter_id') or 'None'}")
            print(f"    - Asset ID:                 {s.get('asset_id') or 'None'}")
            print(f"    - Compliance Assessment:    {s.get('compliance_assessment_name') or 'None'}")
            if s.get("selected_implementation_groups"):
                print(f"    - Implementation Groups:    {', '.join(s['selected_implementation_groups'])}")
            print(f"    - Findings Assessment ID:   {s.get('findings_assessment_id') or 'None'}")
            print(f"    - Audit Findings Count:     {s.get('findings_count', 0)}")
            print(f"    - Risk Assessment ID:       {s.get('risk_assessment_id') or 'None'}")
            print(f"    - Risk Scenarios Created:   {s.get('risk_scenarios_count', 0)}")
            print(f"    - Applied Controls Created: {s.get('applied_controls_count', 0)}")
            print(f"    - Controls Linked to Risks: {s.get('existing_controls_linked', 0)} Active (Existing), {s.get('planned_controls_linked', 0)} To Do (Planned)")
            print(f"    - Vulnerabilities Linked:   {s.get('vulnerabilities_linked', 0)}")
            print(f"    - Threats Linked:           {s.get('threats_linked', 0)}")
    else:
        print("\nNo example applications currently exist in CISO Assistant.")
    print()



def show_status(manager: ExamplesManager, wait_seconds: float = 2.0):
    """Query and display deployment status of all example applications."""
    print("\nChecking deployment status in CISO Assistant...")
    ok, msg = manager.test_connection()
    if not ok:
        print(f"\n[WARNING] Could not connect to API: {msg}")
        print("Ensure the CISO Assistant server is reachable and keys.py has valid credentials.")
        return

    if wait_seconds > 0:
        print(f"Waiting {int(wait_seconds)}s for CISO Assistant to finalize updates...")
        time.sleep(wait_seconds)

    status_list = manager.get_status()
    print_status_table(status_list)


def link_controls_ui(manager: ExamplesManager, target="all"):
    """Link controls to risk scenarios across target applications."""
    ok, msg = manager.test_connection()
    if not ok:
        print(f"\n[ERROR] API Connection Failed: {msg}")
        return

    if target == "all":
        example_apps = manager.get_example_applications()
        print(f"\nLinking existing and planned controls across all {len(example_apps)} example applications...")
        results = manager.link_all_controls_to_risk_scenarios()
        print("\nLinking Summary:")
        for r in results:
            if "error" in r:
                print(f"  * {r.get('app_name', 'Unknown')}: [ERROR] {r['error']}")
            else:
                print(f"  * {r['app_name']}: {r['scenarios_updated']} scenarios updated | "
                      f"{r['existing_controls']} active controls linked, "
                      f"{r['planned_controls']} planned controls linked | "
                      f"{r.get('vulnerabilities_linked', 0)} vulnerabilities linked, "
                      f"{r.get('threats_linked', 0)} threats linked")
        print("\n[SUCCESS] Completed linking controls to risk scenarios.")
    else:
        app = manager.find_example_application(target)
        display_name = app["name"] if app else target
        target_key = app["id"] if app else target
        print(f"\n---> Linking controls to risk scenarios for {display_name}...")
        try:
            r = manager.link_controls_for_application(target_key)
            print(f"     [OK] Scenarios updated: {r['scenarios_updated']}")
            print(f"     [OK] Active controls linked: {r['existing_controls']}")
            print(f"     [OK] Planned controls linked: {r['planned_controls']}")
            print(f"     [OK] Vulnerabilities linked: {r.get('vulnerabilities_linked', 0)}")
            print(f"     [OK] Threats linked: {r.get('threats_linked', 0)}")
            print(f"\n[SUCCESS] Successfully linked controls for {display_name}!")
        except Exception as e:
            print(f"[ERROR] Failed to link controls for {display_name}: {e}")


def create_examples_ui(
    manager: ExamplesManager,
    target="all",
    framework_ref_or_name: str | None = None,
    domain_name: str | None = None,
):
    """Provision example applications in CISO Assistant with answers and risk scenarios."""
    ok, msg = manager.test_connection()
    if not ok:
        print(f"\n[ERROR] API Connection Failed: {msg}")
        return
    if framework_ref_or_name:
        matching_fw = manager.find_target_framework(framework_ref_or_name)
        if not matching_fw:
            print(f"\n[ERROR] Framework '{framework_ref_or_name}' is not installed in CISO Assistant.")
            installed_fws = manager.get_installed_frameworks()
            if installed_fws:
                print("Available installed frameworks in CISO Assistant:")
                for idx, fw in enumerate(installed_fws, start=1):
                    ref_str = f" ({fw['ref_id']})" if fw.get("ref_id") else ""
                    print(f"  {idx}) {fw['name']}{ref_str}")
            print("\nPlease ensure the framework is imported into CISO Assistant before creating applications.")
            return

    target_domain_disp = domain_name or manager.folder_name
    if target == "all":
        example_apps = manager.get_example_applications()
        print(f"\nCreating all {len(example_apps)} example applications in CISO Assistant (Domain: {target_domain_disp})...")
        for app in example_apps:
            app_fw_ref = app.get("framework_ref")
            app_fw_name = app.get("framework_name")
            matching_fw = manager.find_target_framework(app_fw_ref or app_fw_name)
            if not matching_fw:
                print(f"\n---> [SKIPPED] {app['label']}: Associated framework '{app_fw_name}' ({app_fw_ref}) is not installed in CISO Assistant.")
                continue
            print(f"\n---> Provisioning {app['label']} in domain '{target_domain_disp}' (Framework: {matching_fw.get_name()})...")
            try:
                call_kwargs = {"framework_ref_or_name": app_fw_ref}
                if domain_name is not None:
                    call_kwargs["domain_name"] = domain_name
                res = manager.create_example_application(app["id"], **call_kwargs)
                print(f"     [OK] Domain: {res.get('domain_name')} (ID: {res.get('domain_id')})")
                print(f"     [OK] Representative User: {res.get('user_email')} (ID: {res.get('user_id')})")
                print(f"     [OK] TPRM External Entity: {res.get('entity_id')}")
                print(f"     [OK] TPRM Entity Assessment: {res.get('entity_assessment_name')}")
                print(f"     [OK] Perimeter: {res['perimeter_id']}")
                print(f"     [OK] Compliance Assessment: {res['compliance_assessment_name']}")
                print(f"     [OK] Answers Imported: {res['answers_updated']} from {app.get('yaml_path')}")
                print(f"     [OK] Risk Scenarios Evaluated: {res['scenarios_created']}")
                print(f"     [OK] Controls Linked: {res.get('existing_controls_linked', 0)} active, {res.get('planned_controls_linked', 0)} planned")
                print(f"     [OK] Vulnerabilities Linked: {res.get('vulnerabilities_linked', 0)}")
                print(f"     [OK] Threats Linked: {res.get('threats_linked', 0)}")
                print(f"     [OK] Audit Findings Generated: {res.get('findings_count', 0)}")
            except Exception as e:
                print(f"     [FAILED] Error creating {app['name']}: {e}")
        print("\n[SUCCESS] Completed provisioning of example applications.")
        print("Waiting 2s for CISO Assistant to finalize updates before checking status...")
        time.sleep(2)
        show_status(manager, wait_seconds=0)
        print(f"You can now log in to the CISO Assistant UI at {utils.BASE_URL} to visualize the results!")
    else:
        app = manager.find_example_application(target)
        if not app:
            print(f"[ERROR] Unknown application: {target}")
            return
        app_fw_ref = app.get("framework_ref")
        app_fw_name = app.get("framework_name")
        target_fw = framework_ref_or_name or app_fw_ref
        matching_fw = manager.find_target_framework(target_fw)
        if not matching_fw:
            print(f"\n[ERROR] Cannot create {app['name']}: Associated framework '{app_fw_name}' ({app_fw_ref}) is not installed in CISO Assistant.")
            print("Please ensure the framework is installed in CISO Assistant before creating applications.")
            return
        print(f"\n---> Provisioning {app['label']} in domain '{target_domain_disp}' (Framework: {matching_fw.get_name()})...")
        try:
            call_kwargs = {"framework_ref_or_name": target_fw}
            if domain_name is not None:
                call_kwargs["domain_name"] = domain_name
            res = manager.create_example_application(app["id"], **call_kwargs)
            print(f"     [OK] Domain: {res.get('domain_name')} (ID: {res.get('domain_id')})")
            print(f"     [OK] Representative User: {res.get('user_email')} (ID: {res.get('user_id')})")
            print(f"     [OK] TPRM External Entity: {res.get('entity_id')}")
            print(f"     [OK] TPRM Entity Assessment: {res.get('entity_assessment_name')}")
            print(f"     [OK] Perimeter: {res['perimeter_id']}")
            print(f"     [OK] Compliance Assessment: {res['compliance_assessment_name']}")
            print(f"     [OK] Answers Imported: {res['answers_updated']}")
            print(f"     [OK] Risk Scenarios Evaluated: {res['scenarios_created']}")
            print(f"     [OK] Controls Linked: {res.get('existing_controls_linked', 0)} active, {res.get('planned_controls_linked', 0)} planned")
            print(f"     [OK] Vulnerabilities Linked: {res.get('vulnerabilities_linked', 0)}")
            print(f"     [OK] Threats Linked: {res.get('threats_linked', 0)}")
            print(f"     [OK] Audit Findings Generated: {res.get('findings_count', 0)}")
            print(f"\n[SUCCESS] Successfully created {app['name']} in CISO Assistant!")

            print("Waiting 2s for CISO Assistant to finalize updates before checking status...")
            time.sleep(2)
            show_status(manager, wait_seconds=0)
        except Exception as e:
            print(f"[ERROR] Failed to create {app['name']}: {e}")


def create_audit_demo_ui(
    manager: ExamplesManager,
    app_name: str | None = None,
    user_email: str | None = None,
    framework_ref_or_name: str | None = None,
    domain_name: str | None = None,
    implementation_groups: list[str] | None = None,
    control_owner_email: str | None = None,
    risk_approver_email: str | None = None,
    risk_approver_role: str = "ciso",
    existing_app: bool = False,
    audit_name: str | None = None,
    create_new_audit: bool = False,
):
    """Create an application and assign its compliance assessment to a user (interactive audit demo)."""
    ok, msg = manager.test_connection()
    if not ok:
        print(f"\n[ERROR] API Connection Failed: {msg}")
        return

    # Check frameworks in CISO Assistant before offering audit creation
    installed_fws = manager.get_installed_frameworks()
    if not installed_fws:
        print("\n[ERROR] No frameworks found in CISO Assistant.")
        print("Cannot create an audit because CISO Assistant does not have any compliance frameworks installed.")
        print("Please import or load a framework into CISO Assistant first.")
        return

    # If framework explicitly provided, check if it actually exists in CISO Assistant
    if framework_ref_or_name:
        matching_fw = manager.find_target_framework(framework_ref_or_name)
        if not matching_fw:
            print(f"\n[ERROR] Framework '{framework_ref_or_name}' is not installed in CISO Assistant.")
            print("Available installed frameworks in CISO Assistant:")
            for idx, fw in enumerate(installed_fws, start=1):
                ref_str = f" ({fw['ref_id']})" if fw.get("ref_id") else ""
                print(f"  {idx}) {fw['name']}{ref_str}")
            print("\nPlease ensure the framework is imported into CISO Assistant before creating an audit with it.")
            return

    print("\n" + "=" * 80)
    print("      CREATE APPLICATION & ASSIGN AUDIT TO USER (UNANSWERED DEMO)")
    print("=" * 80)
    print("This mode demonstrates what a user sees when assigned an audit:")
    print(" - Creates the application (external entity, perimeter, asset).")
    print(" - Assigns the compliance assessment to a user (creating the user if missing).")
    print(" - Leaves all questions UNANSWERED (0% completion, in progress).")
    print(" - Generates NO risk scenarios or controls until answers are provided.")
    print("-" * 80)

    # 1. Prompt for Application Name (and Domain if in interactive demo)
    is_interactive_demo = (app_name is None)
    if is_interactive_demo:
        existing_apps = []
        if hasattr(manager, "list_existing_applications"):
            try:
                raw_existing = manager.list_existing_applications(force_reload=False)
                if isinstance(raw_existing, list):
                    existing_apps = [a for a in raw_existing if isinstance(a, dict) and a.get("name")]
            except Exception:
                existing_apps = []

        if existing_apps:
            print("\nExisting Applications in CISO Assistant (enter number to reuse, or type a new name):")
            for idx, ex in enumerate(existing_apps, start=1):
                dom_str = f" [{ex['domain_name']}]" if ex.get("domain_name") else ""
                audits_cnt = len(ex.get("existing_audits") or [])
                audit_note = f" ({audits_cnt} audit(s))" if audits_cnt else " (no audit yet)"
                print(f"  {idx}) {ex['name']}{dom_str}{audit_note}")

        default_app_name = "App-Audit-Demo"
        prompt_str = (
            f"Enter application name or existing app # [default: {default_app_name}] (or 'c' to cancel): "
            if existing_apps
            else f"Enter application name [default: {default_app_name}] (or 'c' to cancel): "
        )
        entered = input(prompt_str).strip()
        if entered.lower() in ("c", "cancel"):
            print("Operation canceled.")
            return
        if existing_apps and entered.isdigit() and 1 <= int(entered) <= len(existing_apps):
            picked = existing_apps[int(entered) - 1]
            app_name = picked["name"]
            existing_app = True
            if not domain_name and picked.get("domain_name"):
                domain_name = picked["domain_name"]
            print(f"[INFO] Selected existing application '{app_name}' (domain: {domain_name or 'auto'}).")
        else:
            app_name = entered or default_app_name

        if not domain_name:
            default_domain = manager.folder_name or EXAMPLE_FOLDER_NAME
            dom_prompt = f"Enter target domain [default: {default_domain}] (or 'c' to cancel): "
            dom_input = input(dom_prompt).strip()
            if dom_input.lower() in ("c", "cancel"):
                print("Operation canceled.")
                return
            domain_name = dom_input or default_domain

    # 2. Prompt for Respondent Email
    if not user_email:
        while True:
            email_input = input("Enter respondent email to assign the compliance assessment to (or 'c' to cancel): ").strip()
            if email_input.lower() in ("c", "cancel"):
                print("Operation canceled.")
                return
            if email_input and "@" in email_input:
                user_email = email_input.lower()
                break
            print("[!] Please enter a valid email address (e.g. respondent@example.com).")

    # 2b. Optional distinct Control Owner Email (only prompt during interactive demo)
    if control_owner_email is None and is_interactive_demo:
        try:
            owner_input = input(
                f"Enter accountable control owner email [default: {user_email}] (or 'c' to cancel): "
            ).strip()
        except (StopIteration, EOFError):
            owner_input = ""
        if owner_input.lower() in ("c", "cancel"):
            print("Operation canceled.")
            return
        if owner_input and "@" in owner_input:
            control_owner_email = owner_input.lower()

    # 2c. Optional Risk Approver / CISO Email (only prompt during interactive demo)
    if risk_approver_email is None and is_interactive_demo:
        try:
            approver_input = input(
                "Enter Risk Approver / CISO email to grant approval rights in CISO Assistant [optional, Enter to skip] (or 'c' to cancel): "
            ).strip()
        except (StopIteration, EOFError):
            approver_input = ""
        if approver_input.lower() in ("c", "cancel"):
            print("Operation canceled.")
            return
        if approver_input and "@" in approver_input:
            risk_approver_email = approver_input.lower()

    # 3. Check if user already exists
    user_dict = manager._init_data().get("user_dict")
    user_id = user_dict.get_id_from_email(user_email) if user_dict else None
    first_name = ""
    last_name = ""
    is_third_party = False

    if user_id:
        user_obj = next((u for u in user_dict.get_users() if u.get_id() == user_id), None)
        full_name = user_obj.get_full_name() if user_obj else ""
        print(f"\n[INFO] Found existing user in CISO Assistant: {full_name} ({user_email}) [ID: {user_id}]")
    else:
        print(f"\n[INFO] User '{user_email}' does not exist in CISO Assistant; will be created (first/last name populated by SSO on login).")

    # 4. Prompt for Framework Selection if not provided
    if not framework_ref_or_name:
        ex_spec = manager.find_example_application(app_name) if hasattr(manager, "find_example_application") else None
        if isinstance(ex_spec, dict) and (ex_spec.get("framework_ref") or ex_spec.get("framework_name")):
            assoc_fw_ref = ex_spec.get("framework_ref")
            assoc_fw_name = ex_spec.get("framework_name")
            print(f"\n[INFO] '{app_name}' is an example application associated with framework '{assoc_fw_name}' ({assoc_fw_ref}).")
            framework_ref_or_name = assoc_fw_ref
        else:
            print("\nSelect Framework for Assessment (verified in CISO Assistant):")
            for idx, fw in enumerate(installed_fws, start=1):
                ref_str = f" ({fw['ref_id']})" if fw.get("ref_id") else ""
                print(f" {idx}) {fw['name']}{ref_str}")

            # Show note about catalog frameworks that are not installed in CISO Assistant
            uninstalled_fws = [
                cat for cat in FRAMEWORK_CATALOG
                if not any(
                    f.get("ref_id", "").lower() == cat["ref_id"].lower()
                    or f.get("name", "").lower() == cat["name"].lower()
                    for f in installed_fws
                )
            ]
            if uninstalled_fws:
                uninstalled_str = ", ".join(f"{cat['name']} ({cat['ref_id']})" for cat in uninstalled_fws)
                print(f" [Note: Not installed in CISO Assistant, unavailable for audits: {uninstalled_str}]")

            fw_input = input(f"Enter choice [1-{len(installed_fws)}, default: 1] (or 'c' to cancel): ").strip()
            if fw_input.lower() in ("c", "cancel"):
                print("Operation canceled.")
                return
            if fw_input.isdigit() and 1 <= int(fw_input) <= len(installed_fws):
                selected_fw = installed_fws[int(fw_input) - 1]
                framework_ref_or_name = selected_fw.get("ref_id") or selected_fw.get("name")
            else:
                selected_fw = installed_fws[0]
                framework_ref_or_name = selected_fw.get("ref_id") or selected_fw.get("name")

    # 5. Implementation Groups Selection
    if implementation_groups is None and is_interactive_demo:
        avail_groups = manager.get_framework_implementation_groups(framework_ref_or_name)
        if avail_groups:
            print("\nFramework Implementation Groups (Assessment Tracks):")
            for idx, ig in enumerate(avail_groups, start=1):
                def_mark = " [default selected]" if ig.get("default_selected") else ""
                ref_disp = f" ({ig.get('ref_id')})" if ig.get("ref_id") else ""
                print(f" {idx}) {ig.get('name')}{ref_disp}{def_mark}")
                if ig.get("description"):
                    print(f"     {ig.get('description')}")
            try:
                ig_input = input(
                    f"\nSelect implementation groups [comma-separated 1-{len(avail_groups)}, 'all', or Enter for defaults] (or 'c' to cancel): "
                ).strip()
            except (StopIteration, EOFError):
                ig_input = ""

            if ig_input.lower() in ("c", "cancel"):
                print("Operation canceled.")
                return
            if ig_input.lower() == "all":
                implementation_groups = [ig.get("name") for ig in avail_groups]
            elif ig_input:
                parsed_groups = []
                for part in ig_input.split(","):
                    p = part.strip()
                    if p.isdigit() and 1 <= int(p) <= len(avail_groups):
                        parsed_groups.append(avail_groups[int(p) - 1].get("name"))
                    elif p:
                        parsed_groups.append(p)
                if parsed_groups:
                    implementation_groups = parsed_groups

    target_domain_disp = domain_name or manager.folder_name
    print(f"\n---> Provisioning application '{app_name}' in domain '{target_domain_disp}' and assigning audit to '{user_email}'...")
    try:
        audit_call_kwargs = {
            "app_name": app_name,
            "user_email": user_email,
            "first_name": first_name,
            "last_name": last_name,
            "is_third_party": is_third_party,
            "framework_ref_or_name": framework_ref_or_name,
        }
        if domain_name is not None:
            audit_call_kwargs["domain_name"] = domain_name
        if implementation_groups is not None:
            audit_call_kwargs["implementation_groups"] = implementation_groups
        if control_owner_email is not None:
            audit_call_kwargs["control_owner_email"] = control_owner_email
        if risk_approver_email is not None:
            audit_call_kwargs["risk_approver_email"] = risk_approver_email
            audit_call_kwargs["risk_approver_role"] = risk_approver_role
        if existing_app:
            audit_call_kwargs["existing_app"] = True
        if audit_name:
            audit_call_kwargs["audit_name"] = audit_name
        if create_new_audit:
            audit_call_kwargs["create_new_audit"] = True
        res = manager.create_application_for_audit(**audit_call_kwargs)
        print("\n" + "=" * 80)
        print("          AUDIT DEMONSTRATION APPLICATION READY")
        print("=" * 80)
        print(f" Application Name:         {res['app_name']}")
        print(f" Target Domain:            {res.get('domain_name', 'Examples')} (ID: {res.get('domain_id')})")
        fw_display = res.get("framework_name", "Multi-level DPP")
        fw_ref_disp = f" ({res['framework_ref']})" if res.get("framework_ref") else ""
        print(f" Target Framework:         {fw_display}{fw_ref_disp}")
        if res.get("selected_implementation_groups"):
            print(f" Implementation Groups:    {', '.join(res['selected_implementation_groups'])}")
        print(f" Respondent:               {res['user_email']} (ID: {res['user_id']})")
        print(f" Respondent Status:        {'Newly Created' if res.get('user_created') else 'Existing User Reused'}")
        if res.get("control_owner_email"):
            co_status = "Newly Created" if res.get("control_owner_created") else (
                "Same as Respondent" if res["control_owner_email"] == res["user_email"] else "Existing User Reused"
            )
            print(f" Control Owner:            {res['control_owner_email']} ({co_status})")
        if res.get("risk_approver_email"):
            ra_added = ", ".join(res.get("risk_approver_added_groups") or []) or "already granted"
            print(
                f" Risk Approver / CISO:     {res['risk_approver_email']} "
                f"(role={res.get('risk_approver_role')}, groups={ra_added})"
            )
        print(f" TPRM External Entity:     {res['entity_id']}")
        print(f" TPRM Entity Assessment:   {res['entity_assessment_name']} (ID: {res['entity_assessment_id']})")
        print(f" Compliance Assessment:    {res['compliance_assessment_name']} (ID: {res['compliance_assessment_id']})")
        print(f" Requirements In Scope:    {res.get('requirement_assessments_count', 12)} requirements (All Unanswered)")
        print(f" Assessment Status:        {res.get('compliance_status', 'in_progress').upper()} (0% Completion)")
        print(f" Requirement Assignment:   {res.get('assignment_id') or 'Created & Started'}")
        print("-" * 80)
        print(f" To view and answer this audit, log in to CISO Assistant at:")
        print(f"   {utils.BASE_URL}")
        print(" Navigate to 'Third-Party Risk Management' -> 'Assessments' -> Click the assessment")
        print(" You will see the questionnaire in its initial, uncompleted state ready for input.")
        print("=" * 80)

        print("\nWaiting 2s for CISO Assistant to finalize updates before checking status...")
        time.sleep(2)
        show_status(manager, wait_seconds=0)

    except Exception as e:
        print(f"\n[ERROR] Failed to create audit demonstration for {app_name}: {e}")


def select_audit_implementation_groups_ui(
    manager: ExamplesManager,
    app_name: str | None = None,
    groups: list[str] | None = None,
    mode: str = "add",
):
    """Select or add implementation groups for an existing audit/application."""
    ok, msg = manager.test_connection()
    if not ok:
        print(f"\n[ERROR] API Connection Failed: {msg}")
        return

    print("\n" + "=" * 80)
    print("      SELECT / ADD IMPLEMENTATION GROUPS FOR AN EXISTING AUDIT")
    print("=" * 80)

    # 1. Resolve application name
    if not app_name:
        status_list = manager.get_status()
        deployed_with_ca = [s for s in status_list if s.get("exists") and s.get("compliance_assessment_id")]
        if not deployed_with_ca:
            print("\nNo deployed applications with compliance assessments found.")
            print("Please create an application or audit demonstration first.")
            return

        print("\nSelect Application / Audit to update:")
        for idx, item in enumerate(deployed_with_ca, start=1):
            curr_groups = ", ".join(item.get("selected_implementation_groups") or []) or "None"
            print(f" {idx}) {item['name']} (Framework: {item.get('framework_name') or item.get('framework_ref')}) [Current Groups: {curr_groups}]")

        choice = input(f"Enter choice [1-{len(deployed_with_ca)}] (or 'c' to cancel): ").strip()
        if choice.lower() in ("c", "cancel"):
            print("Operation canceled.")
            return
        if not (choice.isdigit() and 1 <= int(choice) <= len(deployed_with_ca)):
            print("[!] Invalid choice.")
            return
        app_name = deployed_with_ca[int(choice) - 1]["name"]

    try:
        group_info = manager.get_audit_implementation_groups(app_name)
    except Exception as e:
        print(f"\n[ERROR] Failed to inspect implementation groups for {app_name}: {e}")
        return

    print(f"\nTarget Application:        {group_info['app_name']}")
    print(f"Compliance Assessment ID:  {group_info['compliance_assessment_id']}")
    print(f"Target Framework:          {group_info['framework_name']} ({group_info['framework_ref']})")
    curr_sel = group_info.get("selected_implementation_groups", [])
    print(f"Current Selected Groups:   {', '.join(curr_sel) if curr_sel else 'None'}")

    available = group_info.get("available_implementation_groups", [])
    if not available:
        print("\n[!] The target framework has no implementation group definitions.")
        return

    # If groups not provided via arguments, prompt interactively
    if groups is None:
        print("\nChoose update mode:")
        print(" 1) Add further implementation groups (merge with current selection)")
        print(" 2) Replace full selection of implementation groups")
        mode_choice = input("Enter choice [1-2, default: 1] (or 'c' to cancel): ").strip()
        if mode_choice.lower() in ("c", "cancel"):
            print("Operation canceled.")
            return
        mode = "replace" if mode_choice == "2" else "add"

        visible = group_info.get("visible_implementation_groups", [])
        hidden = group_info.get("hidden_implementation_groups", [])
        target_pool = visible if (visible and hidden) else available

        print("\nAvailable Implementation Groups:")
        for idx, ig in enumerate(target_pool, start=1):
            is_active = (ig.get("name") in curr_sel) or (ig.get("ref_id") in curr_sel)
            active_mark = " [CURRENTLY ACTIVE]" if is_active else ""
            def_mark = " [default]" if ig.get("default_selected") else ""
            trig_mark = " [TRIGGERED BY ANSWERS]" if (ig.get("condition_matched") or ig.get("is_pending_trigger")) and not is_active else ""
            ref_disp = f" ({ig.get('ref_id')})" if ig.get("ref_id") else ""
            print(f"  {idx}) {ig.get('name')}{ref_disp}{active_mark}{def_mark}{trig_mark}")
            if ig.get("description"):
                print(f"      {ig.get('description')}")

        if hidden and target_pool is visible:
            hidden_names = ", ".join(h.get("name") or h.get("ref_id") for h in hidden)
            print(f"\n  (Note: {len(hidden)} non-relevant tracks hidden based on answers/profiling: {hidden_names})")
            print("  (Type 'all-tracks' to view and select from all framework tracks)")

        sel_input = input(f"\nEnter groups to {'add' if mode == 'add' else 'set'} [comma-separated 1-{len(target_pool)}, 'all'] (or 'c' to cancel): ").strip()
        if sel_input.lower() in ("c", "cancel"):
            print("Operation canceled.")
            return
        if sel_input.lower() == "all-tracks" and hidden:
            target_pool = available
            print("\nAll Framework Implementation Groups:")
            for idx, ig in enumerate(target_pool, start=1):
                is_active = (ig.get("name") in curr_sel) or (ig.get("ref_id") in curr_sel)
                active_mark = " [CURRENTLY ACTIVE]" if is_active else ""
                def_mark = " [default]" if ig.get("default_selected") else ""
                ref_disp = f" ({ig.get('ref_id')})" if ig.get("ref_id") else ""
                print(f"  {idx}) {ig.get('name')}{ref_disp}{active_mark}{def_mark}")
            sel_input = input(f"\nEnter groups to {'add' if mode == 'add' else 'set'} [comma-separated 1-{len(target_pool)}, 'all'] (or 'c' to cancel): ").strip()
            if sel_input.lower() in ("c", "cancel"):
                print("Operation canceled.")
                return

        if sel_input.lower() == "all":
            groups = [ig.get("name") for ig in target_pool]
        elif sel_input:
            groups = []
            for part in sel_input.split(","):
                p = part.strip()
                if p.isdigit() and 1 <= int(p) <= len(target_pool):
                    groups.append(target_pool[int(p) - 1].get("name"))
                elif p:
                    groups.append(p)
        else:
            print("No groups entered. Operation canceled.")
            return

    try:
        updated = manager.select_audit_implementation_groups(app_name, groups=groups, mode=mode)
        print("\n" + "=" * 80)
        print("       IMPLEMENTATION GROUPS UPDATED SUCCESSFULLY")
        print("=" * 80)
        print(f" Application Name:         {updated['app_name']}")
        print(f" Assessment ID:            {updated['compliance_assessment_id']}")
        print(f" Active Groups:            {', '.join(updated.get('selected_implementation_groups', []))}")
        print("=" * 80)
        print("\nWaiting 2s for CISO Assistant to finalize updates before checking status...")
        time.sleep(2)
        show_status(manager, wait_seconds=0)
    except Exception as e:
        print(f"\n[ERROR] Failed to update implementation groups for {app_name}: {e}")


def assign_audit_implementation_groups_ui(
    manager: ExamplesManager,
    app_name: str | None = None,
    groups: list[str] | None = None,
    user: str | None = None,
    start: bool = True,
):
    """Assign triggered implementation groups for an existing audit/application to a user and start."""
    ok, msg = manager.test_connection()
    if not ok:
        print(f"\n[ERROR] API Connection Failed: {msg}")
        return

    print("\n" + "=" * 80)
    print("      ASSIGN TRIGGERED IMPLEMENTATION GROUPS (MULTI-STEP AUDIT WORKFLOW)")
    print("=" * 80)

    # 1. Resolve application name
    if not app_name:
        status_list = manager.get_status()
        deployed_with_ca = [s for s in status_list if s.get("exists") and s.get("compliance_assessment_id")]
        if not deployed_with_ca:
            print("\nNo deployed applications with compliance assessments found.")
            print("Please create an application or audit demonstration first.")
            return

        print("\nSelect Application / Audit to assign implementation tracks for:")
        for idx, item in enumerate(deployed_with_ca, start=1):
            curr_groups = ", ".join(item.get("selected_implementation_groups") or []) or "None"
            unassigned_count = item.get("unassigned_requirements_count", 0)
            tag = f" [! {unassigned_count} UNASSIGNED REQS]" if unassigned_count > 0 else ""
            print(f" {idx}) {item['name']} (Framework: {item.get('framework_name') or item.get('framework_ref')}) [Active Groups: {curr_groups}]{tag}")

        choice = input(f"Enter choice [1-{len(deployed_with_ca)}] (or 'c' to cancel): ").strip()
        if choice.lower() in ("c", "cancel"):
            print("Operation canceled.")
            return
        if not (choice.isdigit() and 1 <= int(choice) <= len(deployed_with_ca)):
            print("[!] Invalid choice.")
            return
        app_name = deployed_with_ca[int(choice) - 1]["name"]

    try:
        group_info = manager.get_audit_implementation_groups(app_name)
    except Exception as e:
        print(f"\n[ERROR] Failed to inspect implementation groups for {app_name}: {e}")
        return

    print(f"\nTarget Application:        {group_info['app_name']}")
    print(f"Compliance Assessment ID:  {group_info['compliance_assessment_id']}")
    print(f"Target Framework:          {group_info['framework_name']} ({group_info['framework_ref']})")
    print(f"Application Owner:         {group_info.get('app_owner_email') or 'Unknown'}")
    curr_sel = group_info.get("selected_implementation_groups", [])
    print(f"Currently Active Groups:   {', '.join(curr_sel) if curr_sel else 'None'}")
    print(f"Unassigned Requirements:   {group_info.get('unassigned_requirements_count', 0)}")

    existing_asgns = group_info.get("existing_assignments", [])
    if existing_asgns:
        print("\nExisting Assignments:")
        for asgn in existing_asgns:
            print(f" - {asgn.get('name')} (Status: {asgn.get('status')}, Requirements: {asgn.get('requirements_count')})")

    triggered_groups = group_info.get("triggered_implementation_groups", [])
    active_triggered = group_info.get("active_triggered_groups", [])
    unassigned_triggered = group_info.get("unassigned_triggered_groups", [])

    print("\nTriggered Implementation Groups Detected:")
    if not triggered_groups:
        print("  [!] Target framework has no dynamic triggered implementation groups.")
    else:
        for idx, ig in enumerate(triggered_groups, start=1):
            is_active = (ig.get("name") in curr_sel) or (ig.get("ref_id") in curr_sel)
            active_str = "[ACTIVE]" if is_active else "[INACTIVE]"
            trig_qs = ig.get("triggered_by_questions", [])
            q_info = f" (Triggered by: {'; '.join(trig_qs)})" if trig_qs else ""
            print(f"  {idx}) {ig.get('name')} ({ig.get('ref_id')}) {active_str}{q_info}")

    # Resolve groups to assign
    if groups is None:
        default_groups = [g.get("name") for g in (unassigned_triggered or active_triggered or triggered_groups)]
        default_disp = ", ".join(default_groups) if default_groups else "None"
        print(f"\nDefault tracks to assign: {default_disp}")
        sel_input = input("Enter groups to assign [comma-separated names/numbers, 'all', or press Enter for default]: ").strip()
        if sel_input.lower() in ("c", "cancel"):
            print("Operation canceled.")
            return
        if not sel_input:
            groups = default_groups
        elif sel_input.lower() == "all":
            groups = [ig.get("name") for ig in triggered_groups]
        else:
            groups = []
            for part in sel_input.split(","):
                p = part.strip()
                if p.isdigit() and 1 <= int(p) <= len(triggered_groups):
                    groups.append(triggered_groups[int(p) - 1].get("name"))
                elif p:
                    groups.append(p)

    if not groups:
        print("No groups selected for assignment. Operation canceled.")
        return

    # Resolve user to assign to
    user_email = user
    if not user_email:
        app_owner = group_info.get("app_owner_email")
        if app_owner:
            print("\nAssignee Options:")
            print(f" 1) Application Owner ({app_owner})")
            print(" 2) Custom Designated Respondent / Specialist")
            u_choice = input("Enter choice [1-2, default: 1] (or 'c' to cancel): ").strip()
            if u_choice.lower() in ("c", "cancel"):
                print("Operation canceled.")
                return
            if u_choice == "2":
                user_email = input("Enter respondent email address: ").strip()
            else:
                user_email = app_owner
        else:
            user_email = input("Enter respondent email address: ").strip()

        if not user_email:
            print("No email provided. Operation canceled.")
            return

    try:
        res = manager.assign_audit_implementation_groups(
            app_name_or_ca_id=app_name,
            groups=groups,
            user_email=user_email,
            start=start,
        )
        print("\n" + "=" * 80)
        print("       IMPLEMENTATION GROUPS ASSIGNED & STARTED SUCCESSFULLY")
        print("=" * 80)
        print(f" Application Name:         {res['app_name']}")
        print(f" Assessment ID:            {res['compliance_assessment_id']}")
        print(f" Assigned Groups:          {', '.join(res.get('assigned_groups', []))}")
        print(f" Assignee Email:           {res.get('assignee_email')}")
        print(f" Assignment ID:            {res.get('assignment_id')}")
        print(f" Status:                   {res.get('assignment_status')}")
        print(f" Requirements In Scope:    {res.get('assigned_requirements_count')}")
        print("=" * 80)
        print("\nWaiting 2s for CISO Assistant to finalize updates before checking status...")
        time.sleep(2)
        show_status(manager, wait_seconds=0)
    except Exception as e:
        print(f"\n[ERROR] Failed to assign implementation groups for {app_name}: {e}")


def generate_controls_and_risks_ui(
    manager: ExamplesManager,
    app_name: str | None = None,
    answers_source: str | None = None,
    interactive: bool = True,
):
    """Generate Applied Controls and Risk Scenarios for an existing application."""
    ok, msg = manager.test_connection()
    if not ok:
        print(f"\n[ERROR] API Connection Failed: {msg}")
        return

    print("\n" + "=" * 80)
    print("      GENERATE CONTROLS & RISK SCENARIOS FOR AN APPLICATION")
    print("=" * 80)
    print("This option completes the compliance & risk lifecycle for an application:")
    print(" - Detects answered questions (either directly from CISO Assistant UI or answers file).")
    print(" - Generates Applied Controls with priorities calculated from risk levels.")
    print(" - Updates Asset CIA Criticality based on classification answers.")
    print(" - Evaluates dynamic Risk Scenarios using the 4x4 Risk Matrix.")
    print(" - Links Active (existing) and Planned (to do) controls to the scenarios.")
    print("-" * 80)

    # 1. Select Application if not provided
    if not app_name:
        status_list = manager.get_status()
        deployed_apps = [s for s in status_list if s["exists"]]
        if not deployed_apps:
            print("[!] No applications currently deployed in CISO Assistant.")
            entered = input("Enter application name manually (or 'c' to cancel): ").strip()
            if entered.lower() in ("c", "cancel") or not entered:
                print("Operation canceled.")
                return
            app_name = entered
        else:
            print("\nSelect target application:")
            for idx, app in enumerate(deployed_apps, start=1):
                ans_str = app.get("lifecycle_status") or ("Answered" if app.get("audit_answered") else "Unanswered")
                print(f" {idx}) {app['name']:<25} ({ans_str})")
            print(f" {len(deployed_apps) + 1}) Enter custom application name manually")

            sub_choice = input(f"Enter choice [1-{len(deployed_apps) + 1}] (or 'c' to cancel): ").strip()
            if sub_choice.lower() in ("c", "cancel"):
                print("Operation canceled.")
                return
            if sub_choice.isdigit() and 1 <= int(sub_choice) <= len(deployed_apps):
                app_name = deployed_apps[int(sub_choice) - 1]["name"]
            elif sub_choice == str(len(deployed_apps) + 1):
                custom_target = input("Enter application name: ").strip()
                if not custom_target or custom_target.lower() in ("c", "cancel"):
                    print("Operation canceled.")
                    return
                app_name = custom_target
            else:
                print("Invalid choice. Operation canceled.")
                return

    # 2. Select Answers Source if not provided
    answers_to_use = None
    if answers_source:
        answers_to_use = answers_source
    elif interactive:
        # Prompt user whether to use live UI answers or an answers file
        print(f"\nSelect answers source for '{app_name}':")
        print(" 1) Evaluate live answers already submitted in CISO Assistant UI (Default)")
        print(" 2) Load answers from an Example Profile (e.g. App-Secure-Core, App-Vulnerable-Portal)")
        print(" 3) Specify path to custom YAML answers file")
        src_choice = input("Enter choice [1-3, default: 1] (or 'c' to cancel): ").strip()

        if src_choice.lower() in ("c", "cancel"):
            print("Operation canceled.")
            return

        if src_choice == "2":
            example_apps = manager.get_example_applications()
            print("\nSelect example profile to load answers from:")
            for idx, ex_app in enumerate(example_apps, start=1):
                print(f" {idx}) {ex_app['label']}")
            p_choice = input(f"Enter choice [1-{len(example_apps)}]: ").strip()
            if p_choice.isdigit() and 1 <= int(p_choice) <= len(example_apps):
                answers_to_use = example_apps[int(p_choice) - 1].get("yaml_path")
            else:
                print("Invalid choice. Falling back to live UI answers.")
        elif src_choice == "3":
            custom_path = input("Enter path to answers file (YAML): ").strip()
            if not custom_path or not Path(custom_path).exists():
                print(f"[ERROR] File '{custom_path}' does not exist. Falling back to live UI answers.")
            else:
                answers_to_use = custom_path
        else:
            answers_to_use = None
    else:
        answers_to_use = None

    print(f"\n---> Generating controls & risk scenarios for '{app_name}'...")
    if answers_to_use:
        print(f"     Source Answers: {answers_to_use}")
    else:
        print("     Source Answers: Live answers from CISO Assistant UI")

    try:
        res = manager.generate_controls_and_risks_for_application(app_name, yaml_path=answers_to_use)
        print("\n" + "=" * 80)
        print("          CONTROLS & RISK SCENARIOS SUCCESSFULLY GENERATED")
        print("=" * 80)
        print(f" Application Name:         {res['app_name']}")
        print(f" Perimeter ID:             {res['perimeter_id']}")
        print(f" Asset ID:                 {res['asset_id']}")
        print(f" Compliance Assessment:    {res['compliance_assessment_name']}")
        if res.get("answers_updated", 0) > 0:
            print(f" Answers Imported:         {res['answers_updated']}")
        print(f" Applied Controls Created: {res.get('applied_controls_count', 0)}")
        print(f" Risk Scenarios Evaluated: {res.get('scenarios_created', 0)}")
        print(f" Controls Linked:          {res.get('existing_controls_linked', 0)} active, {res.get('planned_controls_linked', 0)} planned")
        print(f" Audit Findings Created:   {res.get('findings_count', 0)}")
        print("-" * 80)

        print(f" View the generated scenarios and controls in CISO Assistant at:")
        print(f"   {utils.BASE_URL}")
        print(" Navigate to 'Risk Management' -> 'Risk Scenarios' or 'Third-Party Risk Management'")
        print("=" * 80)

        print("\nWaiting 2s for CISO Assistant to finalize updates before checking status...")
        time.sleep(2)
        show_status(manager, wait_seconds=0)

    except ValueError as ve:
        print(f"\n[ERROR] Validation failed: {ve}")
    except Exception as e:
        print(f"\n[ERROR] Failed to generate controls and risk scenarios: {e}")


def remove_examples_ui(manager: ExamplesManager, target="all", auto_confirm=False):
    """Teardown and clean up example applications from CISO Assistant."""
    ok, msg = manager.test_connection()
    if not ok:
        print(f"\n[ERROR] API Connection Failed: {msg}")
        return

    status_list = manager.get_status()
    created_examples = [s for s in status_list if s.get("exists")]

    if target == "all":
        if not created_examples:
            print("\nNo example applications currently exist in CISO Assistant. Nothing to remove.")
            return

        print(f"\nFound {len(created_examples)} example application(s) currently created in CISO Assistant:")
        for s in created_examples:
            status_desc = s.get("status") or s.get("lifecycle_status") or "CREATED"
            print(f"  - {s['name']} ({status_desc})")

        if not auto_confirm:
            confirm = input(
                f"\nAre you sure you want to remove these {len(created_examples)} example application(s) from CISO Assistant? [y/N]: "
            ).strip().lower()
            if confirm not in ("y", "yes"):
                print("Operation canceled.")
                return

        print(f"\nRemoving {len(created_examples)} example application(s) from CISO Assistant...")
        for s in created_examples:
            app_id = s["id"]
            app_name = s["name"]
            print(f"---> Deleting {app_name}...")
            try:
                del_res = manager.remove_example_application(app_id)
                print(f"     Deleted: {del_res.get('entity_assessments_deleted', 0)} entity assessment(s), "
                      f"{del_res.get('entities_deleted', 0)} entity(ies), "
                      f"{del_res.get('users_deleted', 0)} user(s), "
                      f"{del_res.get('findings_deleted', 0)} finding(s), "
                      f"{del_res.get('findings_assessments_deleted', 0)} findings assessment(s), "
                      f"{del_res.get('risk_assessments_deleted', 0)} risk assessment(s), "
                      f"{del_res.get('scenarios_deleted', 0)} scenario(s), "
                      f"{del_res.get('compliance_assessments_deleted', 0)} compliance assessment(s), "
                      f"{del_res.get('applied_controls_deleted', 0)} control(s), "
                      f"{del_res.get('assets_deleted', 0)} asset(s), "
                      f"{del_res.get('perimeters_deleted', 0)} perimeter(s).")
            except Exception as e:
                print(f"     [ERROR] Failed to delete {app_name}: {e}")
        print("\n[SUCCESS] Completed removal of example applications.")
    else:
        target_norm = target.strip().lower()
        matching = next(
            (s for s in status_list if s["id"].lower() == target_norm or s["name"].lower() == target_norm),
            None,
        )
        target_name = matching["name"] if matching else target

        app_exists = matching.get("exists") if matching else False
        if not matching:
            data = manager.data or manager._init_data()
            perm_dict = data.get("perimeter_dict")
            ent_dict = data.get("entity_dict")
            asset_dict = data.get("asset_dict")
            p_id = perm_dict.get_id_from_name(target_name) if perm_dict else None
            e_id = ent_dict.get_id_from_name(target_name) if ent_dict else None
            a_id = asset_dict.get_asset_id_from_perimeter_name(target_name) if asset_dict else None
            app_exists = bool(p_id or e_id or a_id)

        if not app_exists:
            print(f"\n[INFO] Application '{target_name}' is not currently created in CISO Assistant. Nothing to remove.")
            return

        if not auto_confirm:
            confirm = input(f"\nAre you sure you want to remove application '{target_name}' from CISO Assistant? [y/N]: ").strip().lower()
            if confirm not in ("y", "yes"):
                print("Operation canceled.")
                return

        print(f"\n---> Removing {target_name} from CISO Assistant...")
        try:
            del_res = manager.remove_example_application(target)
            print(f"     Deleted: {del_res.get('entity_assessments_deleted', 0)} entity assessment(s), "
                  f"{del_res.get('entities_deleted', 0)} entity(ies), "
                  f"{del_res.get('users_deleted', 0)} user(s), "
                  f"{del_res.get('findings_deleted', 0)} finding(s), "
                  f"{del_res.get('findings_assessments_deleted', 0)} findings assessment(s), "
                  f"{del_res.get('risk_assessments_deleted', 0)} risk assessment(s), "
                  f"{del_res.get('scenarios_deleted', 0)} scenario(s), "
                  f"{del_res.get('compliance_assessments_deleted', 0)} compliance assessment(s), "
                  f"{del_res.get('applied_controls_deleted', 0)} control(s), "
                  f"{del_res.get('assets_deleted', 0)} asset(s), "
                  f"{del_res.get('perimeters_deleted', 0)} perimeter(s).")
            print(f"\n[SUCCESS] Successfully removed {target_name} from CISO Assistant!")

        except Exception as e:
            print(f"[ERROR] Failed to remove {target_name}: {e}")


def backup_ui(
    manager: ExamplesManager,
    backup_type: str = "snapshot",
    notes: str | None = None,
    framework: str | None = None,
):
    """Create a backup (database dump, workspace snapshot, or framework answers snapshot)."""
    ok, msg = manager.test_connection()
    if not ok:
        print(f"\n[ERROR] API Connection Failed: {msg}")
        return

    print("\n" + "=" * 80)
    print(f"               CREATING {backup_type.upper()} BACKUP")
    print("=" * 80)

    if backup_type == "dump":
        print("Initiating full database dump via /api/serdes/dump-db/...")
        dump_path = manager.create_database_dump()
        if dump_path:
            stat = manager.inspect_backup(dump_path)
            print("\n[SUCCESS] Database dump successfully created!")
            print(f" File:     {stat['path']}")
            print(f" Size:     {stat['size_formatted']}")
            print(f" SHA-256:  {stat['sha256']}")
        else:
            print("\n[ERROR] Failed to create database dump.")
    elif backup_type in ("framework", "framework_snapshot"):
        print("Exporting framework version & questionnaire answers snapshot...")
        snapshot_path = manager.create_framework_snapshot(framework_id_or_ref=framework, notes=notes)
        stat = manager.inspect_backup(snapshot_path)
        print("\n[SUCCESS] Framework answers snapshot successfully created!")
        print(f" File:      {stat['path']}")
        print(f" Size:      {stat['size_formatted']}")
        print(f" SHA-256:   {stat['sha256']}")
        fw = stat.get("framework", {})
        print(f" Framework: {fw.get('name')} (v{fw.get('version')})")
        counts = stat.get("counts", {})
        print(f" Audits:    {counts.get('compliance_assessments_count')} ({counts.get('total_answers')} answers preserved)")
        if stat.get("notes"):
            print(f" Notes:     {stat.get('notes')}")
    else:
        print("Exporting workspace resources to JSON snapshot...")
        snapshot_path = manager.create_workspace_snapshot()
        stat = manager.inspect_backup(snapshot_path)
        print("\n[SUCCESS] Workspace snapshot successfully created!")
        print(f" File:     {stat['path']}")
        print(f" Size:     {stat['size_formatted']}")
        print(f" SHA-256:  {stat['sha256']}")
        if "counts" in stat:
            print("\nResource Breakdown:")
            for k, v in stat["counts"].items():
                print(f"  - {k.replace('_', ' ').capitalize():<28}: {v}")


def restore_ui(manager: ExamplesManager, file_path: str, dry_run: bool = False):
    """Restore from a backup file (database dump, workspace snapshot, or framework snapshot)."""
    ok, msg = manager.test_connection()
    if not ok:
        print(f"\n[ERROR] API Connection Failed: {msg}")
        return

    path = Path(file_path)
    if not path.exists():
        print(f"\n[ERROR] Backup file not found: {file_path}")
        return

    stat = manager.inspect_backup(path)
    b_type = stat.get("type", "unknown")

    print("\n" + "=" * 80)
    action = "SIMULATING RESTORE (DRY-RUN)" if dry_run else "RESTORE FROM BACKUP"
    print(f"               {action}")
    print("=" * 80)
    print(f" File:     {stat['filename']}")
    print(f" Type:     {b_type}")
    print(f" Size:     {stat['size_formatted']}")
    print(f" SHA-256:  {stat['sha256']}")
    print("-" * 80)

    if b_type == "database_dump" or path.suffix in (".dump", ".sql"):
        print("---> Restoring database via /api/serdes/load-backup/...")
        res = manager.restore_database_dump(path)
        if res is True or (isinstance(res, dict) and not res.get("error")):
            print("\n[SUCCESS] Database restore completed successfully!")
            show_status(manager, wait_seconds=2)
        else:
            print(f"\n[ERROR] Database restore failed: {res}")
    elif b_type == "workspace_snapshot":
        print("---> Restoring workspace resources from JSON snapshot...")
        res = manager.restore_workspace_snapshot(path)
        if res.get("status") == "success":
            print("\n[SUCCESS] Workspace snapshot restored successfully!")
            print(f" Expected Resources: {res.get('expected_counts', {})}")
            print(f" Restored Categories: {list(res.get('restored_counts', {}).keys())}")
            show_status(manager, wait_seconds=2)
        else:
            print(f"\n[ERROR] Snapshot restore failed: {res.get('details')}")
    elif b_type in ("framework_snapshot", "framework_answers_snapshot"):
        print(f"---> Restoring framework answers from snapshot (Dry Run: {dry_run})...")
        res = manager.restore_framework_snapshot(path, dry_run=dry_run)
        if res.get("status") == "success":
            print("\n[SUCCESS] Framework answers restored successfully!")
            print(f" Framework:            {res.get('framework')} (v{res.get('library_version')})")
            print(f" Audits Processed:     {res.get('compliance_assessments_processed')}")
            print(f" Requirements Updated: {res.get('total_requirements_updated')}")
            print(f" Answers Restored:     {res.get('total_answers_restored')}")
            print(f" Answers Remapped:     {res.get('remapped_answers_count')}")
            if res.get("unmapped_questions"):
                print(f" Unmapped Questions:   {res.get('unmapped_questions_count')}")
            if not dry_run:
                show_status(manager, wait_seconds=2)
        else:
            print(f"\n[ERROR] Framework restore failed: {res.get('details')}")
    else:
        print(f"\n[ERROR] Unrecognized backup file format: {path.name}")


def diff_ui(manager: ExamplesManager, snapshot_a: str, snapshot_b: str = "live"):
    """Display visual diff of framework versions and questionnaire answers."""
    path_a = Path(snapshot_a)
    if not path_a.exists():
        print(f"[ERROR] Snapshot file A not found: {snapshot_a}")
        return
    diff = manager.diff_framework_snapshots(path_a, snapshot_b)
    if "error" in diff:
        print(f"[ERROR] Diff failed: {diff.get('details')}")
        return

    print("\n" + "=" * 80)
    print("                     FRAMEWORK SNAPSHOT DIFF")
    print("=" * 80)
    print(f" Base:        {diff.get('source_a')}")
    print(f" Target:      {diff.get('source_b')}")
    print(f" Transition:  {diff.get('version_transition')}")
    print(f" Differences: {diff.get('has_differences')}")

    schema = diff.get("schema_diff", {})
    if schema.get("requirements_added"):
        print(f"\nRequirements Added: {schema['requirements_added']}")
    if schema.get("requirements_removed"):
        print(f"\nRequirements Removed: {schema['requirements_removed']}")
    if schema.get("modified_requirements"):
        print(f"\nModified Requirements ({len(schema['modified_requirements'])}):")
        for m in schema["modified_requirements"]:
            print(f"  - Requirement: {m['requirement']}")
            for q in m.get("added_questions", []):
                print(f"    + Question added: {q['urn']}")
            for q in m.get("removed_questions", []):
                print(f"    - Question removed: {q['urn']}")

    apps = diff.get("applications_diff", [])
    if apps:
        print(f"\nApplication Answer Differences ({len(apps)}):")
        for app in apps:
            print(f"  - {app['compliance_assessment']}: {app['changed_count']} changed requirement(s)")
    else:
        print("\nNo application answer differences detected.")
    print("=" * 80)


def list_backups_ui(manager: ExamplesManager):
    """Display formatted table of all discovered backups."""
    backups = manager.list_backups()
    print("\n" + "=" * 98)
    print("                       DISCOVERED BACKUPS")
    print("=" * 98)
    if not backups:
        print(f"No backups found in '{manager.backup_manager.backup_dir}'.")
        print("Use option 10 or 'python3 main.py --backup' to create one.")
        print("=" * 98)
        return

    sep = "-" * 98
    print(sep)
    print(f"{'#':<3} | {'Backup File':<38} | {'Type':<20} | {'Size':<10} | {'Modified (UTC)':<16}")
    print(sep)
    for idx, b in enumerate(backups, start=1):
        dt = b["modified_at"][:16].replace("T", " ")
        fname = b["filename"]
        if len(fname) > 38:
            fname = fname[:35] + "..."
        b_type = b["type"]
        if b_type == "framework_snapshot":
            fw_ver = b.get("details", {}).get("framework_version")
            if fw_ver:
                b_type = f"fw_snap (v{fw_ver})"
        sz = b["size_formatted"]
        print(f"{idx:<3} | {fname:<38} | {b_type:<20} | {sz:<10} | {dt:<16}")
    print(sep)
    print(f"Total: {len(backups)} backup(s) found in {manager.backup_manager.backup_dir}/")
    print("=" * 98)


def load_framework_ui(
    manager: ExamplesManager,
    target: str,
    backup_type: str = "snapshot",
    force_reload: bool = False,
):
    """Load a framework into CISO Assistant with automated pre-operation backup of existing data."""
    print("\n" + "=" * 80)
    print("           LOAD FRAMEWORK WITH AUTOMATED PRE-LOAD BACKUP")
    print("=" * 80)
    print(f" Target Framework: {target}")
    print(f" Pre-Load Backup:  {backup_type.upper()}")
    print(f" Force Reload:     {'YES' if force_reload else 'NO'}")
    print("=" * 80)
    try:
        res = manager.load_framework(
            target=target,
            backup_first=(backup_type.lower() not in ("none", "no", "skip")),
            backup_type=backup_type,
            force_reload=force_reload,
        )
        if res.get("success"):
            print(f"\n[SUCCESS] {res.get('message', 'Framework loaded successfully.')}")
            print(f"  Framework Name: {res.get('framework_name')}")
            if res.get("ref_id"):
                print(f"  Reference ID:   {res.get('ref_id')}")
            if res.get("version"):
                print(f"  Version:        {res.get('version')}")
            if res.get("action"):
                print(f"  Action Taken:   {res.get('action')}")
            b = res.get("backup", {})
            if b.get("backup_created"):
                print(f"\n---> Pre-Operation Backup Successfully Created:")
                print(f"     File:     {b.get('backup_path')}")
                print(f"     Type:     {b.get('backup_type')}")
                print(f"     Size:     {b.get('size_formatted')}")
                print(f"     SHA-256:  {b.get('checksum')}")
        else:
            print(f"\n[ERROR] Failed to load framework: {res.get('error', 'Unknown error')}")
            b = res.get("backup", {})
            if b.get("backup_created"):
                print(f"  (Note: Pre-operation backup was saved at: {b.get('backup_path')})")
    except Exception as e:
        print(f"\n[ERROR] Framework loading failed: {e}")


def unload_framework_ui(
    manager: ExamplesManager,
    target: str,
    backup_type: str = "snapshot",
):
    """Unload an active framework from CISO Assistant with optional pre-operation backup."""
    print("\n" + "=" * 80)
    print("           UNLOAD FRAMEWORK FROM CISO ASSISTANT")
    print("=" * 80)
    print(f" Target Framework: {target}")
    print(f" Pre-Unload Backup:{backup_type.upper()}")
    print("=" * 80)
    try:
        res = manager.unload_framework(
            identifier=target,
            backup_first=(backup_type.lower() not in ("none", "no", "skip")),
            backup_type=backup_type,
        )
        if res.get("success"):
            print(f"\n[SUCCESS] {res.get('message', 'Framework unloaded successfully.')}")
            b = res.get("backup", {})
            if b.get("backup_created"):
                print(f"---> Pre-Unload Backup Saved: {b.get('backup_path')} ({b.get('size_formatted')})")
        else:
            print(f"\n[ERROR] Failed to unload framework: {res.get('error', 'Unknown error')}")
    except Exception as e:
        print(f"\n[ERROR] Framework unload failed: {e}")


def list_stored_libraries_ui(
    manager: ExamplesManager,
    query: str | None = None,
):
    """Display table of stored libraries available in CISO Assistant's built-in catalog."""
    libs = manager.list_stored_libraries(query=query)
    print("\n" + "=" * 110)
    title = f"STORED LIBRARIES IN CISO ASSISTANT (Filter: '{query}')" if query else "STORED LIBRARIES IN CISO ASSISTANT CATALOG"
    print(f"                       {title}")
    print("=" * 110)
    if not libs:
        print("No matching stored libraries found.")
        print("=" * 110)
        return

    sep = "-" * 110
    print(sep)
    print(f"{'#':<4} | {'Reference ID':<25} | {'Framework Name':<45} | {'Loaded':<8} | {'Ver':<4}")
    print(sep)
    for idx, lib in enumerate(libs[:50], start=1):
        ref = lib.get("ref_id") or "-"
        if len(ref) > 25:
            ref = ref[:22] + "..."
        name = lib.get("name") or "-"
        if len(name) > 45:
            name = name[:42] + "..."
        loaded = "YES" if lib.get("is_loaded") else "NO"
        ver = str(lib.get("version") or "-")
        print(f"{idx:<4} | {ref:<25} | {name:<45} | {loaded:<8} | {ver:<4}")
    print(sep)
    if len(libs) > 50:
        print(f"Showing first 50 of {len(libs)} libraries. Use --query to search specific keywords.")
    else:
        print(f"Total: {len(libs)} library(ies) listed.")
    print("=" * 110)


def create_domain_ui(
    manager: ExamplesManager,
    name: str | None = None,
    description: str | None = None,
    parent_domain: str | None = None,
    interactive: bool = True,
):
    """Create an organizational domain/folder in CISO Assistant."""
    ok, msg = manager.test_connection()
    if not ok:
        print(f"\n[ERROR] API Connection Failed: {msg}")
        return None

    print("\n" + "=" * 80)
    print("                    CREATE A NEW DOMAIN / FOLDER")
    print("=" * 80)
    print("Domains (folders in CISO Assistant) organize perimeters, assessments, and")
    print("assets into hierarchical business units or organizational perimeters.")
    print("-" * 80)

    domains = manager.get_domains()

    # 1. Prompt for Domain Name if not provided
    if not name:
        while True:
            entered = input("Enter domain name (or 'c' to cancel): ").strip()
            if entered.lower() in ("c", "cancel"):
                print("Operation canceled.")
                return None
            if entered:
                name = entered
                break
            print("[!] Domain name cannot be empty.")
    else:
        name = name.strip()
        if not name:
            print("\n[ERROR] Domain name cannot be empty.")
            return None

    # Check if domain already exists
    existing = next((d for d in domains if d.get_name().lower() == name.lower()), None)
    if existing:
        print(f"\n[WARNING] Domain '{name}' already exists in CISO Assistant (ID: {existing.get_id()}).")
        if interactive:
            confirm = input("Do you want to re-use or view this domain? [Y/n] (or 'c' to cancel): ").strip().lower()
            if confirm in ("c", "cancel", "n", "no"):
                print("Operation canceled.")
                return None
            print(f"\nRe-using existing domain '{existing.get_name()}' [ID: {existing.get_id()}].")
            return existing.json_object if hasattr(existing, "json_object") else {"id": existing.get_id(), "name": existing.get_name()}
        else:
            return existing.json_object if hasattr(existing, "json_object") else {"id": existing.get_id(), "name": existing.get_name()}

    # 2. Prompt for Description if not provided and in interactive mode
    if description is None and interactive:
        desc_input = input("Enter domain description [optional, press Enter to skip] (or 'c' to cancel): ").strip()
        if desc_input.lower() in ("c", "cancel"):
            print("Operation canceled.")
            return None
        description = desc_input if desc_input else None

    # 3. Prompt for Parent Domain if not provided and in interactive mode
    parent_id = None
    parent_display_name = "None (Top-level)"
    if parent_domain:
        # Resolve parent domain
        match_id = next((d for d in domains if d.get_id() == parent_domain), None)
        if match_id:
            parent_id = match_id.get_id()
            parent_display_name = f"{match_id.get_name()} ({parent_id})"
        else:
            match_name = next((d for d in domains if d.get_name().lower() == parent_domain.lower()), None)
            if match_name:
                parent_id = match_name.get_id()
                parent_display_name = f"{match_name.get_name()} ({parent_id})"
            else:
                parent_id = parent_domain
                parent_display_name = parent_domain
    elif interactive and domains:
        print("\nSelect Parent Domain (Hierarchical Organization):")
        print(" 0) None (Top-level domain)")
        for idx, d in enumerate(domains, start=1):
            print(f" {idx}) {d.get_name()}")
        p_choice = input(f"Enter choice [0-{len(domains)}, default: 0] (or 'c' to cancel): ").strip()
        if p_choice.lower() in ("c", "cancel"):
            print("Operation canceled.")
            return None
        if p_choice.isdigit() and 1 <= int(p_choice) <= len(domains):
            selected_parent = domains[int(p_choice) - 1]
            parent_id = selected_parent.get_id()
            parent_display_name = f"{selected_parent.get_name()} ({parent_id})"

    print(f"\n---> Provisioning domain '{name}' in CISO Assistant...")
    try:
        res = manager.create_domain(
            name=name,
            description=description,
            parent_folder_id=parent_id,
            create_iam_groups=True,
        )
        if res and (not isinstance(res, dict) or not res.get("error")):
            domain_id = res.get("id") if isinstance(res, dict) else (res.get_id() if hasattr(res, "get_id") else str(res))
            domain_name = res.get("name") if isinstance(res, dict) else (res.get_name() if hasattr(res, "get_name") else name)
            domain_desc = res.get("description") if isinstance(res, dict) else (res.get_description() if hasattr(res, "get_description") else description)

            print("\n" + "=" * 80)
            print("                    DOMAIN SUCCESSFULLY CREATED")
            print("=" * 80)
            print(f" Domain Name:       {domain_name}")
            print(f" Domain ID:         {domain_id}")
            if domain_desc:
                print(f" Description:       {domain_desc}")
            print(f" Parent Domain:     {parent_display_name}")
            print(f" IAM Groups:        Enabled (automatically provisioned)")
            print("-" * 80)
            print(f" View and manage this domain in the CISO Assistant UI at:")
            print(f"   {utils.BASE_URL}")
            print(" Navigate to 'Settings' -> 'Domains' to configure perimeters and roles.")
            print("=" * 80)
            return res
        else:
            err = res.get("details") or res.get("error") if isinstance(res, dict) else "Unknown error"
            print(f"\n[ERROR] Failed to create domain '{name}': {err}")
            return None
    except Exception as e:
        print(f"\n[ERROR] Exception creating domain '{name}': {e}")
        return None


def list_domains_ui(manager: ExamplesManager):
    """Query and display all organizational domains/folders in CISO Assistant."""
    ok, msg = manager.test_connection()
    if not ok:
        print(f"\n[ERROR] API Connection Failed: {msg}")
        return

    domains = manager.get_domains()
    print("\n" + "=" * 80)
    print("                     ORGANIZATIONAL DOMAINS")
    print("=" * 80)
    if not domains:
        print("No domains found in CISO Assistant.")
        print("=" * 80)
        return

    sep = "-" * 80
    print(sep)
    print(f"{'#':<3} | {'Domain Name':<30} | {'Domain ID':<38}")
    print(sep)
    for idx, d in enumerate(domains, start=1):
        name_str = d.get_name()
        if len(name_str) > 30:
            name_str = name_str[:27] + "..."
        print(f"{idx:<3} | {name_str:<30} | {d.get_id():<38}")
    print(sep)
    print(f"Total: {len(domains)} domain(s) in CISO Assistant.")
    print("=" * 80)


def provision_nis2_ui(domain_name: str | None = None):
    """Provision the dedicated NIS2 - ReCyF domain, perimeters, and target assets."""
    from classes.integrations.recyf_domain_manager import ReCyFDomainManager, NIS2_DOMAIN_NAME
    target_domain = domain_name or NIS2_DOMAIN_NAME
    mgr = ReCyFDomainManager(domain_name=target_domain)
    print("\n" + "=" * 80)
    print("      PROVISION DEDICATED DOMAIN & ASSETS FOR NIS 2 / ANSSI RECYF")
    print("=" * 80)
    print(f" Target Domain: {target_domain}")
    print(" This will create or verify:")
    print("  - The dedicated organizational domain for NIS 2 / ReCyF.")
    print("  - 10 dedicated perimeters covering all 20 ReCyF security objectives.")
    print("  - 10 primary & support assets mapped to the 152 assessable requirements.")
    print("-" * 80)

    try:
        res = mgr.provision_nis2_recyf_environment()
        print(f"\n[SUCCESS] Domain: {res['domain_name']} (ID: {res['domain_id']})")
        print("\nProvisioned Perimeters and Assets:")
        for a in res["assets"]:
            t_label = "Primaire" if a["type"] == "PR" else "Support"
            print(f"  * [{a['type']}|{t_label}] {a['name']}")
            print(f"    - Perimeter: {a['perimeter_name']} (ID: {a['perimeter_id']})")
            print(f"    - Asset ID:  {a['id']} ({a['req_count']} ReCyF requirements evaluated)")
        print(f"\n[SUCCESS] Successfully provisioned {len(res['assets'])} assets across {len(res['perimeters'])} perimeters in domain '{res['domain_name']}'!")
    except Exception as e:
        print(f"\n[ERROR] Failed to provision NIS2 ReCyF environment: {e}")


def status_nis2_ui(domain_name: str | None = None):
    """Display status of the dedicated NIS2 - ReCyF domain, perimeters, and assets."""
    from classes.integrations.recyf_domain_manager import ReCyFDomainManager, NIS2_DOMAIN_NAME
    target_domain = domain_name or NIS2_DOMAIN_NAME
    mgr = ReCyFDomainManager(domain_name=target_domain)
    print("\n" + "=" * 80)
    print("         NIS 2 / ANSSI RECYF DEPLOYMENT & ASSET MAPPING STATUS")
    print("=" * 80)
    print(f" Target Domain: {target_domain}")
    print("-" * 80)

    try:
        st = mgr.get_nis2_recyf_status()
        if not st.get("exists"):
            print(f"[INFO] Domain '{target_domain}' does not exist in CISO Assistant.")
            print("Run 'python3 main.py --provision-nis2' to create it.")
            print("=" * 80)
            return

        print(f" Domain: {st['domain_name']} [EXISTS] (ID: {st['domain_id']})")
        print("\n" + "-" * 105)
        print(f"{'#':<3} | {'Type':<4} | {'Asset Name':<38} | {'Reqs':<4} | {'Perimeter Status':<20} | {'Asset Status':<20}")
        print("-" * 105)
        for idx, item in enumerate(st.get("items", []), start=1):
            p_st = f"EXISTS ({item['perimeter_id'][:8]}..)" if item["perimeter_exists"] else "MISSING"
            a_st = f"EXISTS ({item['asset_id'][:8]}..)" if item["asset_exists"] else "MISSING"
            print(f"{idx:<3} | {item['type']:<4} | {item['name']:<38} | {item['req_count']:<4} | {p_st:<20} | {a_st:<20}")
        print("-" * 105)
        print(f"Total: {len(st.get('items', []))} dedicated assets mapped to 152 ReCyF requirements.")
        print("=" * 105)
    except Exception as e:
        print(f"\n[ERROR] Failed to check NIS2 ReCyF status: {e}")


def run_offline_simulation():
    """Run local calculation and matrix lookup without calling the live API."""
    print("\nRunning offline local simulation preview (no API calls)...")
    simulators = {}
    risk_names = {0: "1 - Very Low", 1: "2 - Low", 2: "3 - Medium", 3: "4 - High", 4: "5 - Very High"}
    priority_names = {1: "1 (Urgent)", 2: "2 (High)", 3: "3 (Medium)", 4: "4 (Low)"}

    for app in ExamplesManager.load_example_applications():
        answers_path = app.get("yaml_path")
        if not answers_path or not Path(answers_path).exists():
            continue
        print("=" * 80)
        print(f" APPLICATION: {app['label']}")
        print(f" Profile:     {app['description']}")
        print("=" * 80)

        fw_yaml = app.get("framework_yaml") or utils.get_default_framework_yaml_path()
        if fw_yaml not in simulators:
            simulators[fw_yaml] = ApplicationRiskSimulator(fw_yaml)
        sim = simulators[fw_yaml]

        results = sim.evaluate_application(answers_path)
        conf_impact = results.get("confidentiality_impact", results.get("impact_level", 1))
        avail_impact = results.get("availability_impact", conf_impact)
        if conf_impact == avail_impact:
            print(f"Data Classification Impact: Level {conf_impact} / 4")
        else:
            print(f"Classification Impact: Confidentiality Level {conf_impact} / 4, Availability Level {avail_impact} / 4")

        print("\nRequirement Compliance Scores:")
        for req, score in sorted(results["requirement_scores"].items()):
            if req in sim.req_nodes:
                print(f"  - {req:<30}: {score:>3}%")

        print("\nRisk Scenarios:")
        print(f"{'Scenario Name':<42} | {'LH':<3} | {'Imp':<3} | {'Matrix Risk':<15} | {'Priority':<8}")
        print("-" * 80)
        for sc_name, sc_data in results["scenarios"].items():
            short_name = sc_name[:40] + ".." if len(sc_name) > 42 else sc_name
            r_str = risk_names.get(sc_data["matrix_risk_id"], str(sc_data["matrix_risk_id"]))
            p_str = priority_names.get(sc_data["control_priority"], str(sc_data["control_priority"]))
            print(f"{short_name:<42} | {sc_data['scaled_likelihood']:<3} | {sc_data['scaled_impact']:<3} | {r_str:<15} | {p_str:<8}")
        print("\n")


def run_pipeline():
    """Run the legacy full audit, compliance, and risk orchestration pipeline."""
    print("Running full legacy CISO Assistant orchestration pipeline...")
    data = utils.initialize_data_objects()
    initial_counts = utils.capture_counts(data)

    data["asset_dict"].create_missing_assets(data["perimeter_dict"])
    data["asset_dict"].reload()

    data["compliance_assessment_dict"].create_missing_compliance_assessments(
        data["framework_dict"],
        data["perimeter_dict"],
        data["asset_dict"],
    )

    data["compliance_assessment_dict"].assign_requirements_to_perimeter_owner(
        data["perimeter_dict"],
        data["compliance_assessment_dict"],
        data["requirement_assessment_dict"],
        data["requirement_assignment_dict"],
    )

    data["entity_assessment_dict"].create_external_entity_audits(
        data["entity_dict"],
        data["framework_dict"],
    )

    data["compliance_assessment_dict"].provision_design_phase_controls_for_pre_production(
        data["perimeter_dict"],
        data["requirement_assessment_dict"],
        asset_dict=data["asset_dict"],
    )
    data["applied_control_dict"].reload()

    data["compliance_assessment_dict"].create_risk_assessments(
        data["risk_assessment_dict"],
        data["risk_scenario_dict"],
        data["applied_control_dict"],
        data["asset_dict"],
        data["library_file"],
        data["requirement_assessment_dict"],
        data["risk_matrix_dict"],
        data["framework_dict"],
    )

    data["compliance_assessment_dict"].create_missing_applied_controls(
        data["applied_control_dict"],
        data["perimeter_dict"],
        data["reference_control_dict"],
    )

    data["compliance_assessment_dict"].update_asset_criticality(
        criticality_mapping,
        data["asset_dict"],
    )

    data["compliance_assessment_dict"].create_findings_assessments(
        data["findings_assessment_dict"],
        data["finding_dict"],
        requirement_assessment_dict=data["requirement_assessment_dict"],
        asset_dict=data["asset_dict"],
        vulnerability_dict=data.get("vulnerability_dict"),
        threat_dict=data.get("threat_dict"),
        framework_file=data.get("library_file"),
    )

    final_counts = utils.capture_counts(data)

    utils.print_run_summary(initial_counts, final_counts)


def design_phase_controls_ui(
    manager: ExamplesManager,
    app_name: str,
    framework_ref_or_name: str | None = None,
    implementation_groups: list[str] | None = None,
    eta: str | None = None,
    owner_email: str | None = None,
):
    """Provision applicable design-phase security controls in 'to_do' status for an application."""
    ok, msg = manager.test_connection()
    if not ok:
        print(f"\n[ERROR] API Connection Failed: {msg}")
        return

    print(f"\n---> Provisioning design-phase controls ('to_do') for {app_name}...")
    try:
        res = manager.provision_design_phase_controls(
            app_name=app_name,
            framework_ref_or_name=framework_ref_or_name,
            implementation_groups=implementation_groups,
            eta=eta,
            owner_email=owner_email,
        )
        print(f"     [OK] Framework:              {res['framework']}")
        if res.get("governance_mode"):
            print(f"     [OK] Governance Mode:        {res['governance_mode']}")
        print(f"     [OK] Implementation Groups:  {', '.join(res['implementation_groups']) or 'None'}")
        if res.get("initial_priority") is not None:
            avail_note = (
                f", Availability Impact {res['availability_impact']}/4"
                if res.get("availability_impact") is not None
                and res.get("availability_impact") != res.get("impact_level")
                else ""
            )
            print(
                f"     [OK] Initial Priority:       P{res['initial_priority']} "
                f"(Data Classification Impact {res.get('impact_level', 2)}/4{avail_note})"
            )
        print(f"     [OK] Applicable Controls:    {res['total_applicable']}")
        print(f"     [OK] Newly Created (to_do):  {res['created_count']}")
        print(f"     [OK] Already Existing:       {res['existing_count']}")
        if res.get("status_counts"):
            breakdown = ", ".join(f"{k}={v}" for k, v in sorted(res["status_counts"].items()))
            print(f"     [OK] Status Breakdown:       {breakdown}")
        if res.get("commitment_counts"):
            c_breakdown = ", ".join(f"{k}={v}" for k, v in sorted(res["commitment_counts"].items()) if v)
            if c_breakdown:
                print(f"     [OK] Commitment Breakdown:   {c_breakdown}")
        if res.get("skipped_count"):
            print(f"     [WARN] Skipped:              {res['skipped_count']}")
        print(
            "\nNext step: Review controls in CISO Assistant (or run '--commit-controls' / '--check-design-gate'). "
            "Commit controls with target ETAs ('committed') or decline with written rationale ('declined' / 'deprecated'), "
            "then run '--evaluate-design'."
        )
    except Exception as e:
        print(f"[ERROR] Failed to provision design-phase controls for {app_name}: {e}")


def check_design_commitment_gate_ui(
    manager: ExamplesManager,
    app_name: str,
    framework_ref_or_name: str | None = None,
):
    """Inspect native control commitments and Gate 1 (Design Commitment Gate) status."""
    ok, msg = manager.test_connection()
    if not ok:
        print(f"\n[ERROR] API Connection Failed: {msg}")
        return

    print(f"\n---> Checking Design Commitment Gate (Gate 1) for {app_name}...")
    try:
        res = manager.get_design_commitments(
            app_name=app_name,
            framework_ref_or_name=framework_ref_or_name,
        )
        gate_label = (
            "READY (100% Triaged)"
            if res.get("commitment_ready")
            else ("IN NEGOTIATION" if res.get("commitment_gate_status") == "in_negotiation" else "BLOCKED")
        )
        print(f"     Governance Mode:      {res.get('governance_mode', manager.resolve_governance_mode())}")
        print(f"     Gate 1 Status:        {gate_label}")
        print(
            f"     Commitment Progress:  {res.get('commitment_pct', 0)}% "
            f"({res.get('triaged_count', 0)}/{res.get('total_controls', 0)} triaged)"
        )
        cc = res.get("commitment_counts") or {}
        print(
            f"     Breakdown:            in_negotiation={cc.get('in_negotiation', 0)}, "
            f"committed={cc.get('committed', 0)}, fulfilled={cc.get('fulfilled', 0)}, "
            f"declined={cc.get('declined', 0)}, undefined={cc.get('--', 0)}"
        )
        if res.get("eta_slipped_count"):
            print(f"     ETA Drift:            {res['eta_slipped_count']} control(s) slipped past committed_eta")
        if res.get("reopened_count"):
            print(f"     Reopened Commitments: {res['reopened_count']} control(s)")

        if res.get("controls"):
            print("\n     [CONTROLS]")
            for ctrl in res["controls"]:
                prio = f"P{ctrl['priority']}" if ctrl.get("priority") else "P?"
                eta_str = ctrl.get("eta") or "-"
                c_eta = f" (baseline: {ctrl['committed_eta']})" if ctrl.get("committed_eta") else ""
                drift_tag = " [SLIPPED]" if ctrl.get("eta_slipped") else ""
                reopen_tag = f" [REOPENED x{ctrl['commitment_reopen_count']}]" if ctrl.get("commitment_reopen_count") else ""
                print(
                    f"       - [{prio}] [{ctrl['commitment_state']:<14}] [{ctrl['status']:<11}] "
                    f"{ctrl['name']} | ETA: {eta_str}{c_eta}{drift_tag}{reopen_tag} (id: {ctrl['id']})"
                )

        if res.get("blockers"):
            print("\n     [GATE 1 BLOCKERS]")
            for b in res["blockers"]:
                print(f"       - {b}")
        if res.get("warnings"):
            print("\n     [WARNINGS]")
            for w in res["warnings"]:
                print(f"       - {w}")
    except Exception as e:
        print(f"[ERROR] Failed to check Design Commitment Gate for {app_name}: {e}")


def commit_design_controls_ui(
    manager: ExamplesManager,
    app_name: str,
    commitment_state: str | None = "committed",
    control_ids: list[str] | None = None,
    eta: str | None = None,
    commitment_notes: str | None = None,
    owner_email: str | None = None,
    framework_ref_or_name: str | None = None,
    status: str | None = None,
):
    """Update commitment state and/or control status on design-phase controls."""
    ok, msg = manager.test_connection()
    if not ok:
        print(f"\n[ERROR] API Connection Failed: {msg}")
        return

    mode = manager.resolve_governance_mode()
    scope_str = f"{len(control_ids)} control(s)" if control_ids else "all eligible controls"
    action_label = f"status='{status}'" if status else f"commitment_state='{commitment_state}'"
    print(f"\n---> Updating {action_label} ({mode}) for {scope_str} on {app_name}...")
    try:
        call_kwargs = {
            "app_name": app_name,
            "control_ids": control_ids,
            "commitment_state": None if status else commitment_state,
            "eta": eta,
            "commitment_notes": commitment_notes,
            "owner_email": owner_email,
            "framework_ref_or_name": framework_ref_or_name,
        }
        if status:
            call_kwargs["status"] = status
        res = manager.update_design_control_commitments(**call_kwargs)
        print(f"     [OK] Updated Controls: {res['updated_count']}")
        for uc in res.get("updated_controls", []):
            print(
                f"          - {uc['name']}: {uc['previous_commitment_state']} -> {uc['commitment_state']} "
                f"(status={uc['status']}, eta={uc.get('eta') or '-'})"
            )
        if res.get("errors"):
            print(f"     [WARN] Errors ({res['failed_count']}):")
            for err in res["errors"]:
                print(f"          - {err.get('name') or err.get('control_id')}: {err.get('error')}")
        if res.get("evaluation"):
            ev = res["evaluation"]
            print(
                f"     [OK] Auto-Evaluated Declined Controls: declined={ev.get('declined_count', 0)}, "
                f"scenarios_raised={len(ev.get('risk_scenarios_created', []))}, "
                f"pruned={len(ev.get('risk_scenarios_removed', []))}"
            )
        cs = res.get("commitment_summary") or {}
        if cs:
            print(
                f"     [OK] Gate 1 Status: {str(cs.get('commitment_gate_status', '')).upper()} "
                f"({cs.get('commitment_pct', 0)}% triaged, {cs.get('uncommitted_count', 0)} uncommitted)"
            )
    except Exception as e:
        print(f"[ERROR] Failed to update control commitments for {app_name}: {e}")


def evaluate_design_phase_controls_ui(
    manager: ExamplesManager,
    app_name: str,
    framework_ref_or_name: str | None = None,
):
    """Evaluate design-phase control decisions ('deprecated' -> risk scenarios)."""
    ok, msg = manager.test_connection()
    if not ok:
        print(f"\n[ERROR] API Connection Failed: {msg}")
        return

    print(f"\n---> Evaluating design-phase control decisions for {app_name}...")
    try:
        res = manager.evaluate_design_phase_controls(
            app_name=app_name,
            framework_ref_or_name=framework_ref_or_name,
        )
        print(f"     [OK] Framework:                  {res['framework']}")
        print(f"     [OK] Impact Level:               {res['impact_level']}/4")
        print(f"     [OK] Accepted / Planned Controls: {res['accepted_count']}")
        print(f"     [OK] Declined ('deprecated'/'declined'): {res['declined_count']}")
        if res.get("commitment_counts"):
            c_breakdown = ", ".join(f"{k}={v}" for k, v in sorted(res["commitment_counts"].items()) if v)
            if c_breakdown:
                print(f"     [OK] Commitment Breakdown:        {c_breakdown}")
        print(f"     [OK] Risk Scenarios Raised:       {len(res['risk_scenarios_created'])}")
        if res.get("partial_decline_scenarios"):
            print(f"     [OK]   (Partial Declines):        {len(res['partial_decline_scenarios'])}")
        for sc in res["risk_scenarios_created"]:
            print(f"          - {sc}")
        if res["risk_scenarios_removed"]:
            print(f"     [OK] Stale Scenarios Pruned:      {len(res['risk_scenarios_removed'])}")
    except Exception as e:
        print(f"[ERROR] Failed to evaluate design-phase decisions for {app_name}: {e}")


def check_go_live_readiness_ui(
    manager: ExamplesManager,
    app_name: str,
    framework_ref_or_name: str | None = None,
    strict: bool = False,
    conditional_max_eta_days: int = 90,
):
    """Run tiered Go-Live readiness gate check for a design-phase application without mutating state."""
    ok, msg = manager.test_connection()
    if not ok:
        print(f"\n[ERROR] API Connection Failed: {msg}")
        return

    mode_str = " [STRICT]" if strict else f" [Tiered Gate: P3/P4 <= {conditional_max_eta_days}d]"
    print(f"\n---> Checking Go-Live readiness for {app_name}{mode_str}...")
    try:
        kwargs = {
            "app_name": app_name,
            "framework_ref_or_name": framework_ref_or_name,
        }
        if strict:
            kwargs["strict"] = True
        if conditional_max_eta_days != 90:
            kwargs["conditional_max_eta_days"] = conditional_max_eta_days
        res = manager.check_go_live_readiness(**kwargs)
        if not res["ready"]:
            gate_label = "BLOCKED"
        elif res.get("conditional_go_live"):
            cond_tags = []
            if res.get("conditional_open_count"):
                cond_tags.append(f"{res['conditional_open_count']} P3/P4 deferred")
            if res.get("exception_waived_count"):
                cond_tags.append(f"{res['exception_waived_count']} Security-Exception waived")
            gate_label = f"CONDITIONAL GO-LIVE ({', '.join(cond_tags) or 'Deferred'})"
        else:
            gate_label = "READY FOR GO-LIVE"
        print(f"     Gate Status:          {gate_label}")
        print(f"     Lifecycle Stage:      {res['lifecycle_stage']}")
        if res.get("asset_lifecycle_stage"):
            print(f"     Asset Lifecycle:      {res['asset_lifecycle_stage']}")
        open_detail = ""
        if res.get("open_count") and (
            res.get("blocking_open_count") is not None
            or res.get("conditional_open_count")
            or res.get("exception_waived_count")
        ):
            parts = [
                f"{res.get('blocking_open_count', 0)} blocking",
                f"{res.get('conditional_open_count', 0)} conditional P3/P4",
            ]
            if res.get("exception_waived_count"):
                parts.append(f"{res.get('exception_waived_count', 0)} exception-waived")
            open_detail = f" [{', '.join(parts)}]"
        print(
            f"     Control Completion:   {res['completion_pct']}% "
            f"({res['active_count']} active / {res['open_count']} open{open_detail} / {res['declined_count']} declined)"
        )
        if res.get("commitment_gate_status"):
            cc = res.get("commitment_counts") or {}
            print(
                f"     Commitment Gate (G1): {str(res['commitment_gate_status']).upper()} "
                f"({res.get('commitment_pct', 0)}% triaged | in_negotiation={cc.get('in_negotiation', 0)}, "
                f"committed={cc.get('committed', 0)}, fulfilled={cc.get('fulfilled', 0)}, declined={cc.get('declined', 0)})"
            )
        if res.get("eta_slipped_count"):
            print(f"     ETA Slippage Drift:   {res['eta_slipped_count']} control(s) past committed_eta")
        if res["overdue_count"]:
            print(f"     Overdue Controls:     {res['overdue_count']} (as of {res['as_of_date']})")
        print(f"     Risk Scenarios:       {len(res['accepted_risk_scenarios'])} treated/accepted, {len(res['unaccepted_risk_scenarios'])} open")
        ra_list = res.get("risk_acceptances") or []
        if ra_list:
            ra_active = sum(1 for a in ra_list if a.get("is_active_acceptance"))
            ra_pending = sum(1 for a in ra_list if a.get("is_pending"))
            ra_expired = sum(1 for a in ra_list if a.get("is_accepted") and a.get("is_expired"))
            print(
                f"     Risk Acceptances:     {len(ra_list)} total "
                f"(active={ra_active}, pending={ra_pending}, expired={ra_expired})"
            )

        if res["blockers"]:
            print("\n     [BLOCKERS]")
            for b in res["blockers"]:
                print(f"       - {b}")
        if res["warnings"]:
            print("\n     [WARNINGS]")
            for w in res["warnings"]:
                print(f"       - {w}")

        carryover = res.get("carryover") or {}
        if carryover.get("inferred_tracks"):
            print(f"\n     Inferred Operational Tracks: {', '.join(carryover['inferred_tracks'])}")
    except Exception as e:
        print(f"[ERROR] Failed to check Go-Live readiness for {app_name}: {e}")


def promote_to_production_ui(
    manager: ExamplesManager,
    app_name: str,
    framework_ref_or_name: str | None = None,
    force: bool = False,
    dry_run: bool = False,
    activate_tracks: bool = False,
    strict: bool = False,
    conditional_max_eta_days: int = 90,
):
    """Run tiered Go-Live gate and promote a 'To be built' application to 'Existing app'."""
    ok, msg = manager.test_connection()
    if not ok:
        print(f"\n[ERROR] API Connection Failed: {msg}")
        return

    mode_str = " [DRY RUN]" if dry_run else (" [FORCE]" if force else (" [STRICT]" if strict else ""))
    print(f"\n---> Promoting {app_name} to Production ('Existing app'){mode_str}...")
    try:
        kwargs = {
            "app_name": app_name,
            "framework_ref_or_name": framework_ref_or_name,
            "force": force,
            "dry_run": dry_run,
            "activate_tracks": activate_tracks,
        }
        if strict:
            kwargs["strict"] = True
        if conditional_max_eta_days != 90:
            kwargs["conditional_max_eta_days"] = conditional_max_eta_days
        res = manager.promote_to_production(**kwargs)
        if res.get("blocked"):
            print(f"     [BLOCKED] {res['message']}")
            for b in res["readiness"]["blockers"]:
                print(f"       - {b}")
            print("\n     Resolve these blockers or re-run with '--force' to override the Go-Live gate.")
            return

        status_tag = "[DRY RUN]" if dry_run else "[OK]"
        print(f"     {status_tag} {res['message']}")
        if res.get("forced"):
            print("     [WARN] Promotion was forced despite open Go-Live blockers.")
        elif res.get("conditional_go_live"):
            print("     [WARN] Conditional Go-Live: deferred/waived controls remain actively tracked and must be completed within their target ETAs / Security Exception windows.")
        print(f"     {status_tag} Selected IGs:        {', '.join(res.get('selected_implementation_groups') or [])}")
        print(f"     {status_tag} Controls Preserved:  {res.get('preserved_controls_count', 0)}")
        for act in res.get("actions") or []:
            print(f"          - {act}")
    except Exception as e:
        print(f"[ERROR] Failed to promote {app_name} to production: {e}")


def list_design_security_exceptions_ui(manager: ExamplesManager, app_name: str):
    """Display all Security Exceptions associated with an application's design controls."""
    ok, msg = manager.test_connection()
    if not ok:
        print(f"\n[ERROR] API Connection Failed: {msg}")
        return
    print(f"\n---> Listing Security Exceptions for {app_name}...")
    try:
        res = manager.get_design_security_exceptions(app_name)
        print(
            f"     Total: {res['total']} | Active Waivers: {res['active_waivers_count']} | "
            f"Pending: {res['pending_count']} | Expired: {res['expired_count']}"
        )
        for exc in res.get("security_exceptions") or []:
            tag = "ACTIVE WAIVER" if exc.get("is_active_waiver") else str(exc.get("status", "")).upper()
            ctrls = ", ".join(exc.get("applied_control_names") or exc.get("applied_controls") or [])
            print(
                f"     - [{tag}] {exc.get('name')} (id={exc.get('id')}, expires={exc.get('expiration_date') or 'N/A'})"
            )
            if ctrls:
                print(f"         Controls: {ctrls}")
            if exc.get("justification"):
                print(f"         Rationale: {exc['justification']}")
    except Exception as e:
        print(f"[ERROR] Failed to list Security Exceptions for {app_name}: {e}")


def create_design_security_exception_ui(
    manager: ExamplesManager,
    app_name: str,
    control_ids: list[str],
    name: str,
    expiration_date: str,
    description: str,
    status: str = "in_review",
    severity: int = 2,
    owner_email: str | None = None,
    framework_ref_or_name: str | None = None,
):
    """Create a time-bound Security Exception waiving open design controls for phased rollout."""
    ok, msg = manager.test_connection()
    if not ok:
        print(f"\n[ERROR] API Connection Failed: {msg}")
        return
    print(f"\n---> Creating Security Exception '{name}' for {app_name} (status={status}, expires={expiration_date})...")
    try:
        res = manager.create_design_security_exception(
            app_name=app_name,
            name=name,
            control_ids=control_ids,
            expiration_date=expiration_date,
            description=description,
            status=status,
            severity=severity,
            owner_email=owner_email,
            evaluate_after=True,
            framework_ref_or_name=framework_ref_or_name,
        )
        exc = res.get("security_exception") or {}
        print(f"     [OK] Security Exception created (id={exc.get('id')}, status={exc.get('status')}, expires={exc.get('expiration_date')})")
        ev = res.get("evaluation") or {}
        if ev.get("waived_scenarios"):
            print(f"     [OK] Interim Risk Scenario(s) updated: {', '.join(ev['waived_scenarios'])}")
    except Exception as e:
        print(f"[ERROR] Failed to create Security Exception for {app_name}: {e}")


def list_risk_acceptances_ui(manager: ExamplesManager, app_name: str = "all"):
    """Display Risk Acceptances (application-scoped or workspace-wide)."""
    ok, msg = manager.test_connection()
    if not ok:
        print(f"\n[ERROR] API Connection Failed: {msg}")
        return
    scope = app_name if (app_name and app_name.lower() != "all") else "all applications"
    print(f"\n---> Listing Risk Acceptances for {scope}...")
    try:
        res = manager.get_risk_acceptances(app_name=app_name)
        print(
            f"     Total: {res['total']} | Active: {res['active_count']} | "
            f"Pending: {res['pending_count']} | Expired: {res['expired_count']} | "
            f"Rejected/Revoked: {res['closed_count']} | Open Scenarios: {res['open_scenarios_count']}"
        )
        for acc in res.get("risk_acceptances") or []:
            tag = "ACTIVE" if acc.get("is_active_acceptance") else str(acc.get("state", "")).upper()
            if acc.get("is_accepted") and acc.get("is_expired"):
                tag = "EXPIRED"
            scenarios = ", ".join(acc.get("risk_scenario_names") or acc.get("risk_scenarios") or [])
            print(
                f"     - [{tag}] {acc.get('name')} "
                f"(id={acc.get('id')}, state={acc.get('state')}, expires={acc.get('expiry_date') or 'N/A'}, "
                f"approver={acc.get('approver') or 'Unassigned'})"
            )
            if scenarios:
                print(f"         Scenarios: {scenarios}")
            if acc.get("justification"):
                print(f"         Justification: {acc['justification']}")
    except Exception as e:
        print(f"[ERROR] Failed to list Risk Acceptances for {scope}: {e}")


def create_risk_acceptance_ui(
    manager: ExamplesManager,
    app_name: str,
    name: str = "",
    scenario_ids: list[str] | None = None,
    approver_email: str | None = None,
    expiry_date: str | None = None,
    justification: str = "",
    description: str = "",
    submit: bool = False,
    auto_accept: bool = False,
    grant_approver_role: bool = True,
    approver_role_profile: str = "approver",
):
    """Create (and optionally submit/accept) a Risk Acceptance for an application's Risk Scenarios."""
    ok, msg = manager.test_connection()
    if not ok:
        print(f"\n[ERROR] API Connection Failed: {msg}")
        return
    print(f"\n---> Creating Risk Acceptance for {app_name}...")
    try:
        res = manager.create_risk_acceptance(
            app_name=app_name,
            name=name,
            scenario_ids=scenario_ids,
            approver_email=approver_email,
            expiry_date=expiry_date,
            justification=justification,
            description=description,
            submit=submit,
            auto_accept=auto_accept,
            grant_approver_role=grant_approver_role,
            approver_role_profile=approver_role_profile,
        )
        acc = res.get("risk_acceptance") or {}
        print(
            f"     [OK] Risk Acceptance created: '{acc.get('name')}' "
            f"(id={acc.get('id')}, state={acc.get('state')}, expires={acc.get('expiry_date') or 'N/A'})"
        )
        if res.get("approver_role_granted"):
            print(f"     [OK] Granted CISO Assistant '{approver_role_profile}' approval permissions to '{approver_email}'.")
        targeted = res.get("targeted_scenarios") or []
        if targeted:
            print(f"     [OK] Linked Risk Scenario(s): {', '.join(s.get('name') or s.get('id') for s in targeted)}")
    except Exception as e:
        print(f"[ERROR] Failed to create Risk Acceptance for {app_name}: {e}")


def grant_risk_approver_ui(
    manager: ExamplesManager,
    user_email: str,
    domain_name: str | None = None,
    role_profile: str = "ciso",
):
    """Grant CISO or Domain Approver permissions to a user in CISO Assistant."""
    ok, msg = manager.test_connection()
    if not ok:
        print(f"\n[ERROR] API Connection Failed: {msg}")
        return
    print(f"\n---> Provisioning Risk Approver / CISO role ('{role_profile}') for '{user_email}'...")
    try:
        res = manager.provision_risk_approver(
            user_email=user_email,
            domain_name=domain_name,
            role_profile=role_profile,
        )
        added = ", ".join(res.get("added_groups") or []) or "already assigned"
        print(
            f"     [OK] User:   {res.get('user_email')} (ID={res.get('user_id')}, created={res.get('user_created')})"
        )
        print(f"     [OK] Domain: {res.get('domain_name')} | Role Profile: {res.get('role_profile')}")
        print(f"     [OK] Groups: {added} | Can Approve Risks: {res.get('can_approve')}")
    except Exception as e:
        print(f"[ERROR] Failed to grant Risk Approver / CISO role for '{user_email}': {e}")


def list_risk_approvers_ui(
    manager: ExamplesManager,
    domain_name: str | None = None,
):
    """Display eligible Risk Acceptance approvers for a domain."""
    ok, msg = manager.test_connection()
    if not ok:
        print(f"\n[ERROR] API Connection Failed: {msg}")
        return
    try:
        res = manager.get_domain_approvers(domain_name=domain_name)
        print(f"\n---> Risk Acceptance Approvers in domain '{res.get('domain_name')}' (folder={res.get('folder_id')}):")
        eligible = res.get("eligible_approvers") or []
        if not eligible:
            print("     (No eligible approvers found)")
        else:
            for a in eligible:
                tag = "Admin" if a.get("is_admin") else "Approver"
                print(f"     - {a.get('email')} [{tag}] (id={a.get('id')})")
    except Exception as e:
        print(f"[ERROR] Failed to list Risk Approvers: {e}")


def risk_acceptance_action_ui(
    manager: ExamplesManager,
    acceptance_id: str,
    action: str,
):
    """Execute a workflow transition (submit, accept, reject, revoke, draft) or delete a Risk Acceptance."""
    ok, msg = manager.test_connection()
    if not ok:
        print(f"\n[ERROR] API Connection Failed: {msg}")
        return
    norm_action = str(action or "").strip().lower()
    print(f"\n---> Executing '{norm_action}' on Risk Acceptance '{acceptance_id}'...")
    try:
        if norm_action == "delete":
            manager.delete_risk_acceptance(acceptance_id=acceptance_id)
            print(f"     [OK] Risk Acceptance '{acceptance_id}' deleted.")
        else:
            res = manager.transition_risk_acceptance(acceptance_id=acceptance_id, action=norm_action)
            acc = res.get("risk_acceptance") or {}
            print(
                f"     [OK] Risk Acceptance '{acc.get('name') or acceptance_id}' "
                f"transitioned via '{norm_action}' -> state='{acc.get('state')}'."
            )
    except Exception as e:
        print(f"[ERROR] Failed to execute '{norm_action}' on Risk Acceptance '{acceptance_id}': {e}")


def interactive_menu(manager: ExamplesManager):
    """Run the interactive console menu for managing example applications."""
    while True:
        print_banner(manager.folder_name)
        print(" 1) List / Check Status of Examples in CISO Assistant")
        print(" 2) Create ALL Examples in CISO Assistant (Simulate Answers via API)")
        print(" 3) Create a Specific Example Application (Simulate Answers via API)")
        print(" 4) Create Application & Assign Audit to User (Interactive Demo - Unanswered)")
        print(" 5) Generate Controls & Risk Scenarios for an Application")
        print(" 6) Remove ALL Examples from CISO Assistant")
        print(" 7) Remove a Specific Application")
        print(" 8) Run Offline Simulation (Local Preview without API)")
        print(" 9) Backup & Restore Management (Dumps, Snapshots, Restores, Listing)")
        print(" 10) Create a New Domain (Organizational Folder)")
        print(" 11) Launch Web UI & REST API Dashboard (http://127.0.0.1:5000)")
        print(" 12) Provision / Check NIS2 - ReCyF Dedicated Domain & Assets")
        print(" 13) Select Implementation Groups for an Audit (Add / Modify Groups)")
        print(" 14) Assign Triggered Implementation Groups (Multi-Step Audit Workflow)")
        print(" 15) Manage Frameworks (Load New Frameworks & Backup Existing Data)")
        print(" 16) Design-Phase Controls, Commitments (Gate 1) & Go-Live Gate (Gate 2)")
        print(" 0) Exit")
        print("=" * 80)

        choice = input("Enter your choice [0-15]: ").strip()

        if choice == "1":
            show_status(manager, wait_seconds=2.0)
        elif choice == "2":
            create_examples_ui(manager, target="all")
        elif choice == "3":
            installed_fws = manager.get_installed_frameworks()
            if not installed_fws:
                print("\n[ERROR] No frameworks found in CISO Assistant.")
                print("Cannot create example applications because CISO Assistant does not have any compliance frameworks installed.")
                continue

            example_apps = manager.get_example_applications()
            print("\nSelect example application to create:")
            for idx, app in enumerate(example_apps, start=1):
                fw_name = app.get("framework_name", "Multi-level DPP")
                fw_ref = app.get("framework_ref", "mls")
                is_fw_installed = any(
                    f.get("ref_id", "").lower() == fw_ref.lower()
                    or f.get("name", "").lower() == fw_name.lower()
                    for f in installed_fws
                )
                fw_status = f"[{fw_name}]" if is_fw_installed else f"[{fw_name} - NOT INSTALLED]"
                print(f" {idx}) {app['label']} {fw_status}")

            sub_choice = input(f"Enter choice [1-{len(example_apps)}] (or 'c' to cancel): ").strip()
            if sub_choice.lower() in ("c", "cancel"):
                pass
            elif sub_choice.isdigit() and 1 <= int(sub_choice) <= len(example_apps):
                selected = example_apps[int(sub_choice) - 1]
                assoc_fw_name = selected.get("framework_name", "Multi-level DPP")
                assoc_fw_ref = selected.get("framework_ref", "mls")

                matching_fw = manager.find_target_framework(assoc_fw_ref) or manager.find_target_framework(assoc_fw_name)
                if not matching_fw:
                    print(f"\n[ERROR] Cannot create {selected['name']}: Associated framework '{assoc_fw_name}' ({assoc_fw_ref}) is not installed in CISO Assistant.")
                    print(f"Please install or import '{assoc_fw_name}' into CISO Assistant first.")
                    continue

                # Offer only to create with the associated framework
                print(f"\nSelected Application:  {selected['label']}")
                print(f"Associated Framework:  {assoc_fw_name} ({assoc_fw_ref}) [Installed in CISO Assistant]")
                confirm = input(f"Create '{selected['name']}' with associated framework '{assoc_fw_name}'? [Y/n] (or 'c' to cancel): ").strip().lower()
                if confirm in ("c", "cancel", "n", "no"):
                    print("Operation canceled.")
                    continue

                create_examples_ui(manager, target=selected["id"], framework_ref_or_name=assoc_fw_ref)
        elif choice == "4":
            create_audit_demo_ui(manager)
        elif choice == "5":
            generate_controls_and_risks_ui(manager)
        elif choice == "6":
            remove_examples_ui(manager, target="all")
        elif choice == "7":
            print("\nSelect application to remove:")
            status_list = manager.get_status()
            deployed_apps = [s for s in status_list if s["exists"]]
            if not deployed_apps:
                print("No deployed applications found.")
            else:
                for idx, app in enumerate(deployed_apps, start=1):
                    print(f" {idx}) {app['name']}")
                print(f" {len(deployed_apps) + 1}) Enter custom application name manually")
                sub_choice = input(f"Enter choice [1-{len(deployed_apps) + 1}] (or 'c' to cancel): ").strip()
                if sub_choice.isdigit() and 1 <= int(sub_choice) <= len(deployed_apps):
                    selected = deployed_apps[int(sub_choice) - 1]
                    remove_examples_ui(manager, target=selected["name"])
                elif sub_choice == str(len(deployed_apps) + 1):
                    custom_target = input("Enter application name to remove: ").strip()
                    if custom_target:
                        remove_examples_ui(manager, target=custom_target)
        elif choice == "8":
            run_offline_simulation()
        elif choice == "9":
            print("\nSelect Backup & Restore action:")
            print(" 1) Create Workspace Snapshot Backup (Portable JSON export)")
            print(" 2) Create Full Database Dump (Server-side /api/serdes/dump-db/)")
            print(" 3) Create Framework & Questionnaire Answers Snapshot (Pre-Update Backup)")
            print(" 4) Restore from Backup File (Dump, Workspace Snapshot, or Framework Snapshot)")
            print(" 5) Diff Framework Snapshots / Compare with Live State")
            print(" 6) List Discovered Backups")
            b_choice = input("Enter choice [1-6, default: 1] (or 'c' to cancel): ").strip()
            if b_choice.lower() in ("c", "cancel"):
                pass
            elif b_choice == "2":
                backup_ui(manager, backup_type="dump")
            elif b_choice == "3":
                notes = input("Enter optional notes for this framework snapshot (or press Enter): ").strip() or None
                backup_ui(manager, backup_type="framework", notes=notes)
            elif b_choice == "4":
                backups = manager.list_backups()
                if not backups:
                    print("No backups found in default directory.")
                    file_input = input("Enter backup file path (or 'c' to cancel): ").strip()
                    if file_input and file_input.lower() not in ("c", "cancel"):
                        restore_ui(manager, file_input)
                else:
                    print("\nSelect backup to restore:")
                    for idx, b in enumerate(backups, start=1):
                        b_desc = b['type']
                        if b['type'] == 'framework_snapshot':
                            b_desc = f"Framework Snapshot (v{b.get('details', {}).get('framework_version')})"
                        print(f" {idx}) {b['filename']} ({b_desc}, {b['size_formatted']})")
                    print(f" {len(backups) + 1}) Enter custom path manually")
                    r_sub = input(f"Enter choice [1-{len(backups) + 1}] (or 'c' to cancel): ").strip()
                    if r_sub.isdigit() and 1 <= int(r_sub) <= len(backups):
                        sel_b = backups[int(r_sub) - 1]
                        if sel_b['type'] == 'framework_snapshot':
                            dry = input("Simulate restore with Dry Run? [Y/n, default: Y]: ").strip().lower() != "n"
                            restore_ui(manager, sel_b["path"], dry_run=dry)
                        else:
                            restore_ui(manager, sel_b["path"])
                    elif r_sub == str(len(backups) + 1):
                        file_input = input("Enter custom backup file path: ").strip()
                        if file_input:
                            restore_ui(manager, file_input)
            elif b_choice == "5":
                fw_snaps = [b for b in manager.list_backups() if b.get("type") == "framework_snapshot"]
                if not fw_snaps:
                    print("No framework snapshots found to diff.")
                else:
                    print("\nSelect base framework snapshot:")
                    for idx, b in enumerate(fw_snaps, start=1):
                        print(f" {idx}) {b['filename']} ({b.get('details', {}).get('framework_ref_id')} v{b.get('details', {}).get('framework_version')})")
                    s_idx = input(f"Enter choice [1-{len(fw_snaps)}] (or 'c' to cancel): ").strip()
                    if s_idx.isdigit() and 1 <= int(s_idx) <= len(fw_snaps):
                        base_snap = fw_snaps[int(s_idx) - 1]["path"]
                        print("Select comparison target: 1) Live CISO Assistant State (Default), 2) Another snapshot file")
                        t_choice = input("Enter choice [1-2, default: 1]: ").strip()
                        target = "live"
                        if t_choice == "2":
                            target = input("Enter path to second snapshot file: ").strip()
                        diff_ui(manager, base_snap, target)
            elif b_choice == "6":
                list_backups_ui(manager)
            else:
                backup_ui(manager, backup_type="snapshot")
        elif choice == "10":
            create_domain_ui(manager)
        elif choice == "11":
            import importlib
            import sys
            import webbrowser
            for mod_name in list(sys.modules.keys()):
                if mod_name == "web" or mod_name.startswith("web."):
                    try:
                        importlib.reload(sys.modules[mod_name])
                    except Exception:
                        pass
            from web import create_app
            url = "http://127.0.0.1:5000"
            print(f"\nLaunching CISO Assistant Web UI at {url} (and via Caddy at https://localhost:8443/orchestrator/) ...")
            print("Press Ctrl+C in this terminal to stop the Web UI and return to the menu.\n")
            try:
                webbrowser.open(url)
            except Exception:
                pass
            try:
                w_app = create_app()
                w_app.run(host="0.0.0.0", port=5000, debug=False)
            except KeyboardInterrupt:
                print("\nWeb UI server stopped.")
        elif choice == "12":
            print("\nSelect NIS2 / ReCyF action:")
            print(" 1) View NIS2 - ReCyF Domain, Perimeters & Assets Status")
            print(" 2) Provision / Ensure NIS2 - ReCyF Domain, Perimeters & Assets")
            nis_choice = input("Enter choice [1-2, default: 1] (or 'c' to cancel): ").strip()
            if nis_choice.lower() in ("c", "cancel"):
                pass
            elif nis_choice == "2":
                provision_nis2_ui()
            else:
                status_nis2_ui()
        elif choice == "13":
            select_audit_implementation_groups_ui(manager)
        elif choice == "14":
            assign_audit_implementation_groups_ui(manager)
        elif choice == "15":
            print("\n" + "=" * 80)
            print("       MANAGE FRAMEWORKS (LOAD NEW FRAMEWORKS & BACKUP DATA)")
            print("=" * 80)
            print(" 1) Load Framework from Local File (YAML / XLSX) with Automatic Backup")
            print(" 2) Load Framework from CISO Assistant Catalog (375+ available) with Automatic Backup")
            print(" 3) Unload an Installed Framework (with Optional Backup)")
            print(" 4) List Stored Libraries in CISO Assistant Catalog")
            print(" 5) Create Standalone Backup (Snapshot / Dump / Framework Answers)")
            f_choice = input("Enter choice [1-5, default: 1] (or 'c' to cancel): ").strip()
            if f_choice.lower() in ("c", "cancel"):
                pass
            elif f_choice == "2":
                q = input("Enter search keyword for stored library (or press Enter for all): ").strip() or None
                libs = manager.list_stored_libraries(query=q)
                if not libs:
                    print("No matching stored libraries found.")
                else:
                    print("\nSelect library to load:")
                    for idx, lib in enumerate(libs[:25], start=1):
                        loaded_tag = "[ALREADY LOADED]" if lib.get("is_loaded") else "[AVAILABLE]"
                        print(f" {idx}) {lib['name']} ({lib.get('ref_id')}) {loaded_tag}")
                    sel_idx = input(f"Enter choice [1-{min(len(libs), 25)}] (or 'c' to cancel): ").strip()
                    if sel_idx.isdigit() and 1 <= int(sel_idx) <= min(len(libs), 25):
                        chosen_lib = libs[int(sel_idx) - 1]
                        b_type = input("Backup type before load [snapshot/dump/none, default: snapshot]: ").strip().lower() or "snapshot"
                        load_framework_ui(manager, target=chosen_lib["id"], backup_type=b_type)
            elif f_choice == "3":
                installed = manager.get_installed_frameworks()
                if not installed:
                    print("No installed frameworks found to unload.")
                else:
                    print("\nSelect installed framework to unload:")
                    for idx, fw in enumerate(installed, start=1):
                        print(f" {idx}) {fw['name']} ({fw.get('ref_id')})")
                    u_idx = input(f"Enter choice [1-{len(installed)}] (or 'c' to cancel): ").strip()
                    if u_idx.isdigit() and 1 <= int(u_idx) <= len(installed):
                        chosen_fw = installed[int(u_idx) - 1]
                        b_type = input("Backup type before unload [snapshot/dump/none, default: snapshot]: ").strip().lower() or "snapshot"
                        unload_framework_ui(manager, target=chosen_fw.get("ref_id") or chosen_fw["name"], backup_type=b_type)
            elif f_choice == "4":
                q = input("Filter query (or press Enter to list): ").strip() or None
                list_stored_libraries_ui(manager, query=q)
            elif f_choice == "5":
                backup_ui(manager)
            else:
                f_path = input("Enter path to framework file (.yaml, .yml, .xlsx) [default: YML/appsec.yml]: ").strip() or "YML/appsec.yml"
                b_type = input("Backup type before load [snapshot/dump/none, default: snapshot]: ").strip().lower() or "snapshot"
                force = input("Force reload if already loaded? [y/N]: ").strip().lower() == "y"
                load_framework_ui(manager, target=f_path, backup_type=b_type, force_reload=force)
        elif choice == "16":
            active_gm = manager.resolve_governance_mode()
            print(f"\nSelect Design-Phase Controls, Commitments & Go-Live Gate action [Mode: {active_gm}]:")
            print(" 1) Provision applicable controls from profiling/tracks")
            print(" 2) Check Design Gate (Gate 1 — inspect commitments / ETA agreements & drift)")
            print(" 3) Update control commitments or status (Commit / Active / Decline / Reopen)")
            print(" 4) Evaluate design decisions ('deprecated' / 'declined' controls -> Risk Scenarios)")
            print(" 5) Check Go-Live readiness gate (Gate 2 — read-only)")
            print(" 6) Promote to Production ('To be built' -> 'Existing app')")
            print(" 7) Switch SbD Governance Operating Model (two_user / solo_hybrid / solo_status)")
            d_choice = input("Enter choice [1-7, default: 1] (or 'c' to cancel): ").strip()
            if d_choice.lower() in ("c", "cancel"):
                pass
            elif d_choice == "7":
                print("\nAvailable SbD Governance Operating Models:")
                print("  1) two_user    - PM commits (Gate 1), CISO verifies & fulfills (Gate 2) [Full native SoD]")
                print("  2) solo_hybrid - Solo CISO (CISO as owner): Commit locks ETA baseline, close via status='active'")
                print("  3) solo_status - Solo CISO (PM stays owner): Gate 1 & 2 run purely on status + ETA (no SoD)")
                gm_pick = input(f"Select model [1-3 or name, current: {active_gm}]: ").strip().lower()
                gm_map = {"1": "two_user", "2": "solo_hybrid", "3": "solo_status"}
                gm_val = gm_map.get(gm_pick, gm_pick)
                if gm_val:
                    try:
                        updated_gm = manager.set_governance_mode(gm_val)
                        print(f"\n[OK] Active SbD Governance Model set to: {updated_gm['governance_mode']} — {updated_gm['active_mode_info']['label']}")
                    except ValueError as ve:
                        print(f"\n[ERROR] {ve}")
            elif d_choice == "2":
                app_n = input("Enter application name: ").strip()
                if app_n:
                    fw_n = input("Framework ref_id/name [default: auto / appsec]: ").strip() or None
                    check_design_commitment_gate_ui(manager, app_name=app_n, framework_ref_or_name=fw_n)
            elif d_choice == "3":
                app_n = input("Enter application name: ").strip()
                if app_n:
                    if active_gm == "solo_status":
                        st_val = input("Target control status [to_do/in_progress/active/deprecated, or Enter for ETA-only]: ").strip().lower() or None
                        c_st = None
                    else:
                        st_val = input("Direct control status override [active/in_progress/deprecated, or Enter to use commitment_state]: ").strip().lower() or None
                        c_st = None if st_val else (input("Target commitment_state [committed/declined/fulfilled/in_negotiation, default: committed]: ").strip().lower() or "committed")
                    c_ids_raw = input("Control UUIDs (comma-separated, or Enter for all eligible): ").strip()
                    c_ids = [x.strip() for x in c_ids_raw.split(",") if x.strip()] if c_ids_raw else None
                    eta_val = input("Target ETA (YYYY-MM-DD, optional): ").strip() or None
                    notes_val = input("Commitment notes / decline justification (required for declined/deprecated): ").strip() or None
                    commit_design_controls_ui(
                        manager,
                        app_name=app_n,
                        commitment_state=c_st,
                        status=st_val,
                        control_ids=c_ids,
                        eta=eta_val,
                        commitment_notes=notes_val,
                    )
            elif d_choice == "4":
                app_n = input("Enter application name: ").strip()
                if app_n:
                    fw_n = input("Framework ref_id/name [default: auto / appsec]: ").strip() or None
                    evaluate_design_phase_controls_ui(manager, app_name=app_n, framework_ref_or_name=fw_n)
            elif d_choice == "5":
                app_n = input("Enter application name: ").strip()
                if app_n:
                    fw_n = input("Framework ref_id/name [default: auto / appsec]: ").strip() or None
                    check_go_live_readiness_ui(manager, app_name=app_n, framework_ref_or_name=fw_n)
            elif d_choice == "6":
                app_n = input("Enter application name: ").strip()
                if app_n:
                    fw_n = input("Framework ref_id/name [default: auto / appsec]: ").strip() or None
                    act_t = input("Activate inferred operational tracks immediately? [y/N]: ").strip().lower() == "y"
                    dry_r = input("Dry-run preview only? [y/N]: ").strip().lower() == "y"
                    frc = input("Force promote even if Go-Live blockers exist? [y/N]: ").strip().lower() == "y"
                    promote_to_production_ui(
                        manager,
                        app_name=app_n,
                        framework_ref_or_name=fw_n,
                        force=frc,
                        dry_run=dry_r,
                        activate_tracks=act_t,
                    )
            else:
                app_n = input("Enter application name: ").strip()
                if app_n:
                    fw_n = input("Framework ref_id/name [default: auto / appsec]: ").strip() or None
                    grps_raw = input("Explicit implementation groups (comma-separated, or Enter to auto-detect): ").strip()
                    grps = [g.strip() for g in grps_raw.split(",") if g.strip()] if grps_raw else None
                    eta_val = input("Target Go-Live ETA (YYYY-MM-DD, optional): ").strip() or None
                    owner_val = input("Accountable control owner email (optional, Enter for intake/perimeter owner): ").strip() or None
                    design_phase_controls_ui(
                        manager,
                        app_name=app_n,
                        framework_ref_or_name=fw_n,
                        implementation_groups=grps,
                        eta=eta_val,
                        owner_email=owner_val,
                    )
        elif choice in ("0", "q", "exit"):
            print("\nGoodbye!")
            break
        else:
            print("\n[!] Invalid choice. Please select an option from 0 to 16.")

        input("\nPress [Enter] to return to the menu...")


def main():
    """Main CLI entrypoint."""
    parser = argparse.ArgumentParser(
        description="Manage CISO Assistant example applications and simulate answers in the UI via API."
    )
    parser.add_argument(
        "--status",
        action="store_true",
        help="Check deployment status of example applications in CISO Assistant.",
    )
    parser.add_argument(
        "--wait",
        type=float,
        default=2.0,
        help="Seconds to wait for CISO Assistant updates before checking status (default: 2.0s).",
    )
    parser.add_argument(
        "--create",
        metavar="APP_NAME",
        help="Create example application in CISO Assistant ('all' or specific name/id like 'app_secure_core').",
    )
    parser.add_argument(
        "--create-audit",
        nargs="?",
        const="App-Audit-Demo",
        metavar="APP_NAME",
        help="Create application (or reuse an existing app) and assign compliance assessment to user without answers ('App-Audit-Demo' or custom name).",
    )
    parser.add_argument(
        "--existing-app",
        action="store_true",
        help="With --create-audit: require the application to already exist in CISO Assistant and reuse its Domain, Perimeter, Asset, and Entity.",
    )
    parser.add_argument(
        "--audit-name",
        metavar="AUDIT_NAME",
        help="With --create-audit: optional custom name for the Compliance Assessment.",
    )
    parser.add_argument(
        "--new-audit",
        action="store_true",
        help="With --create-audit: always create a new separate Compliance Assessment even if one already exists for the same framework.",
    )
    parser.add_argument(
        "--groups", "--implementation-groups",
        metavar="GROUPS",
        help="Comma-separated implementation groups (e.g. 'custom_app,baseline' or 'all') to use with --create-audit, --select-groups, or --add-groups.",
    )
    parser.add_argument(
        "--select-groups",
        metavar="APP_NAME",
        help="Select / replace implementation groups for an existing audit/application (used with --groups).",
    )
    parser.add_argument(
        "--add-groups",
        metavar="APP_NAME",
        help="Select further implementation groups (add to existing) for an existing audit/application (used with --groups).",
    )
    parser.add_argument(
        "--assign-groups",
        metavar="APP_NAME",
        help="Assign triggered implementation groups for an audit to a user and start the assignment (used with --groups and --user).",
    )
    parser.add_argument(
        "--user",
        "--respondent",
        dest="user",
        metavar="EMAIL",
        help="Respondent user email assigned to answer the compliance assessment (used with --create-audit / --assign-groups).",
    )
    parser.add_argument(
        "--control-owner",
        metavar="EMAIL",
        help="Accountable control owner email for the Asset, Perimeter, and provisioned controls (used with --create-audit, --design-controls, --commit-controls; defaults to --user/--respondent when omitted).",
    )
    parser.add_argument(
        "--framework",
        metavar="FRAMEWORK",
        help="Framework reference ID or name to use (discovered dynamically from YML/ or installed in CISO Assistant).",
    )
    parser.add_argument(
        "--domain",
        metavar="DOMAIN",
        help="Target domain/folder name to create applications in (creates domain if missing; default: 'Examples').",
    )
    parser.add_argument(
        "--generate-risks",
        nargs="?",
        const="App-Audit-Demo",
        metavar="APP_NAME",
        help="Generate applied controls and risk scenarios for an application ('App-Audit-Demo' or custom name).",
    )
    parser.add_argument(
        "--answers",
        metavar="FILE_OR_PROFILE",
        help="Optional YAML file or example profile name/id to load answers from when generating risks.",
    )
    parser.add_argument(
        "--link-controls",
        nargs="?",
        const="all",
        metavar="APP_NAME",
        help="Link existing and planned controls to risk scenarios ('all' or specific name/id).",
    )
    parser.add_argument(
        "--remove",
        metavar="APP_NAME",
        help="Remove example application from CISO Assistant ('all' or specific name/id).",
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Run offline local calculation without connecting to the API.",
    )
    parser.add_argument(
        "--pipeline",
        action="store_true",
        help="Run the full legacy orchestration pipeline.",
    )
    parser.add_argument(
        "--backup",
        nargs="?",
        const="snapshot",
        choices=["snapshot", "dump", "framework"],
        metavar="TYPE",
        help="Create a backup ('snapshot' for JSON export, 'dump' for database dump, or 'framework' for framework answers snapshot).",
    )
    parser.add_argument(
        "--notes",
        metavar="TEXT",
        help="Optional descriptive notes for snapshots.",
    )
    parser.add_argument(
        "--diff-snapshots",
        nargs="+",
        metavar="PATH",
        help="Diff framework snapshots or compare snapshot against live state (e.g. '--diff-snapshots snap.json [live]').",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Simulate restore operation without applying live changes.",
    )
    parser.add_argument(
        "--restore",
        metavar="BACKUP_PATH",
        help="Restore CISO Assistant state from a backup file (dump or snapshot).",
    )
    parser.add_argument(
        "--list-backups",
        action="store_true",
        help="List all discovered backup files and snapshots.",
    )
    parser.add_argument(
        "--load-framework",
        metavar="TARGET",
        help="Load a framework into CISO Assistant from local YAML/XLSX file or from built-in catalog (with automatic pre-operation backup of existing data).",
    )
    parser.add_argument(
        "--backup-before-load",
        choices=["snapshot", "dump", "framework", "none"],
        default="snapshot",
        metavar="TYPE",
        help="Type of backup to create before loading a framework ('snapshot' [default], 'dump', 'framework', or 'none').",
    )
    parser.add_argument(
        "--unload-framework",
        metavar="TARGET",
        help="Unload an active framework from CISO Assistant.",
    )
    parser.add_argument(
        "--force-reload",
        action="store_true",
        help="Force reloading/updating a framework even if already loaded.",
    )
    parser.add_argument(
        "--list-stored-libraries",
        action="store_true",
        help="List available stored libraries in CISO Assistant's built-in catalog (375+ frameworks).",
    )
    parser.add_argument(
        "--query",
        metavar="TEXT",
        help="Filter stored libraries by search keyword.",
    )
    parser.add_argument(
        "--create-domain",
        nargs="?",
        const="",
        metavar="DOMAIN_NAME",
        help="Create a new domain/folder in CISO Assistant ('--create-domain' or '--create-domain \"My Domain\"').",
    )
    parser.add_argument(
        "--description",
        metavar="TEXT",
        help="Optional description for the domain (used with --create-domain).",
    )
    parser.add_argument(
        "--parent-domain",
        metavar="PARENT",
        help="Optional parent domain name or UUID (used with --create-domain).",
    )
    parser.add_argument(
        "--list-domains",
        action="store_true",
        help="List all existing organizational domains/folders in CISO Assistant.",
    )
    parser.add_argument(
        "--log-level",
        choices=["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"],
        help="Set logging output verbosity level (default: WARNING, or LOG_LEVEL env var).",
    )
    parser.add_argument(
        "-y", "--yes",
        action="store_true",
        help="Auto-confirm removal prompts.",
    )
    parser.add_argument(
        "--web",
        action="store_true",
        help="Launch the modern CISO Assistant Web UI and REST API dashboard.",
    )
    parser.add_argument(
        "--web-host",
        default="0.0.0.0",
        metavar="HOST",
        help="Host interface to bind the Web UI to (default: 0.0.0.0).",
    )
    parser.add_argument(
        "--web-port",
        type=int,
        default=5000,
        metavar="PORT",
        help="Port to listen on for the Web UI (default: 5000).",
    )
    parser.add_argument(
        "--web-open",
        action="store_true",
        help="Automatically open the Web UI in the default browser upon launch.",
    )
    parser.add_argument(
        "--web-auth-mode",
        choices=["auto", "session", "api_key"],
        default=os.getenv("ORCHESTRATOR_AUTH_MODE", "auto"),
        help=(
            "Web UI authentication mode: 'auto' (default: per-user CISO Assistant session when proxied, "
            "loopback API key fallback), 'session' (strict per-user session for local & Entra ID SSO), "
            "or 'api_key' (legacy static API key)."
        ),
    )
    parser.add_argument(
        "--web-trust-proxy-host",
        action="store_true",
        default=os.getenv("ORCHESTRATOR_TRUST_PROXY_HOST", "").strip().lower() in ("1", "true", "yes", "on"),
        help="Trust X-Forwarded-Host for CSRF origin validation when behind a trusted reverse proxy (e.g., Caddy).",
    )
    parser.add_argument(
        "--provision-nis2",
        action="store_true",
        help="Provision dedicated domain, perimeters, and assets for NIS2 / ReCyF in CISO Assistant.",
    )
    parser.add_argument(
        "--status-nis2",
        action="store_true",
        help="Check deployment status of NIS2 / ReCyF domain, perimeters, and assets in CISO Assistant.",
    )
    parser.add_argument(
        "--design-controls",
        metavar="APP_NAME",
        help="Provision applicable design-phase security controls in 'to_do' / 'in_negotiation' state for an application (auto-detected from profiling answers or explicit --groups).",
    )
    parser.add_argument(
        "--check-design-gate",
        metavar="APP_NAME",
        help="Run Gate 1 (Design Commitment Gate) check to inspect native control commitments, pending negotiations, and ETA slippage.",
    )
    parser.add_argument(
        "--commit-controls",
        metavar="APP_NAME",
        help="Update native commitment_state on design-phase controls (use with --commitment-state, --control-ids, --eta, --commitment-notes).",
    )
    parser.add_argument(
        "--governance-mode",
        choices=["two_user", "solo_hybrid", "solo_status"],
        default=None,
        help="SbD governance operating model: 'two_user' (PM commits, CISO fulfills — full SoD), 'solo_hybrid' (CISO commits ETA baseline, closes via status='active'), or 'solo_status' (PM stays owner, status + ETA only).",
    )
    parser.add_argument(
        "--commitment-state",
        choices=["in_negotiation", "committed", "declined", "fulfilled", "not_applicable", "--"],
        default=None,
        help="Target native commitment_state (or 'not_applicable' to mark irrelevant without raising risk) used with --commit-controls (defaults to 'committed' when no other update flag is provided).",
    )
    parser.add_argument(
        "--control-status",
        choices=["to_do", "in_progress", "active", "deprecated", "on_hold"],
        default=None,
        help="Optional direct control status update for --commit-controls (useful in solo_hybrid / solo_status modes).",
    )
    parser.add_argument(
        "--control-ids",
        metavar="UUIDS",
        help="Optional comma-separated AppliedControl UUIDs to update with --commit-controls (defaults to all eligible controls).",
    )
    parser.add_argument(
        "--commitment-notes",
        metavar="TEXT",
        help="Commitment notes or decline justification applied with --commit-controls.",
    )
    parser.add_argument(
        "--evaluate-design",
        metavar="APP_NAME",
        help="Evaluate design-phase control decisions: exclude 'deprecated'/'declined' controls from planned mitigations and raise Risk Scenarios for them.",
    )
    parser.add_argument(
        "--eta",
        metavar="YYYY-MM-DD",
        help="Optional target Go-Live ETA date applied to newly provisioned design-phase controls (--design-controls).",
    )
    parser.add_argument(
        "--check-go-live",
        metavar="APP_NAME",
        help="Run Go-Live readiness gate check for a design-phase ('To be built') application without modifying state.",
    )
    parser.add_argument(
        "--promote-to-production",
        metavar="APP_NAME",
        help="Promote a design-phase ('To be built') application to production ('Existing app') after verifying the Go-Live readiness gate.",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Force promotion to production even when Go-Live readiness blockers exist (used with --promote-to-production).",
    )
    parser.add_argument(
        "--activate-tracks",
        action="store_true",
        help="Also activate inferred operational tracks (e.g. baseline, custom_app, infra) immediately upon --promote-to-production.",
    )
    parser.add_argument(
        "--strict-gate",
        action="store_true",
        help="Strict Go-Live gate mode: disable Conditional Go-Live and block on any open control regardless of priority/ETA.",
    )
    parser.add_argument(
        "--conditional-max-eta-days",
        type=int,
        default=90,
        metavar="DAYS",
        help="Maximum days ahead an open P3/P4 control ETA may be to qualify for Conditional Go-Live (default: 90).",
    )
    parser.add_argument(
        "--list-exceptions",
        metavar="APP_NAME",
        help="List all Security Exceptions linked to an application's design controls.",
    )
    parser.add_argument(
        "--create-exception",
        metavar="APP_NAME",
        help="Create a time-bound Security Exception waiving open control(s) (e.g., phased ESB auth rollout) for Conditional Go-Live.",
    )
    parser.add_argument(
        "--exception-name",
        metavar="NAME",
        help="Title of the Security Exception created with --create-exception.",
    )
    parser.add_argument(
        "--exception-expiry",
        metavar="YYYY-MM-DD",
        help="Mandatory expiration date (YYYY-MM-DD) for the Security Exception created with --create-exception.",
    )
    parser.add_argument(
        "--exception-reason",
        metavar="TEXT",
        help="Written rationale and compensating controls for the Security Exception created with --create-exception.",
    )
    parser.add_argument(
        "--exception-status",
        choices=["draft", "in_review", "approved"],
        default="in_review",
        help="Initial status of the Security Exception created with --create-exception (default: in_review).",
    )
    parser.add_argument(
        "--exception-severity",
        type=int,
        choices=[0, 1, 2, 3, 4],
        default=2,
        help="Severity level (0=Info .. 4=Critical) for the Security Exception (default: 2=Medium).",
    )
    parser.add_argument(
        "--list-risk-acceptances",
        metavar="APP_NAME",
        help="List formal Risk Acceptances for an application (or 'all' for workspace-wide).",
    )
    parser.add_argument(
        "--create-risk-acceptance",
        metavar="APP_NAME",
        help="Create a formal Risk Acceptance for open or specified Risk Scenario(s) of an application.",
    )
    parser.add_argument(
        "--ra-name",
        metavar="NAME",
        help="Title of the Risk Acceptance created with --create-risk-acceptance.",
    )
    parser.add_argument(
        "--ra-scenarios",
        metavar="IDS_OR_NAMES",
        help="Comma-separated Risk Scenario UUIDs/names to accept (default: 'open' for all unaccepted scenarios).",
    )
    parser.add_argument(
        "--ra-approver",
        metavar="EMAIL_OR_UUID",
        help="Approver email, full name, or User UUID for --create-risk-acceptance.",
    )
    parser.add_argument(
        "--ra-approver-role",
        choices=["approver", "ciso", "global_ciso"],
        default="approver",
        help="Role profile to grant to --ra-approver if not yet authorized: 'approver' (<Domain> - Approver), 'ciso' (<Domain> - Domain manager + Approver), or 'global_ciso' (Global Analyst + Global Approver).",
    )
    parser.add_argument(
        "--no-grant-approver-role",
        action="store_true",
        help="Do not automatically grant CISO Assistant Approver permissions when creating a Risk Acceptance (strict RBAC).",
    )
    parser.add_argument(
        "--risk-approver",
        "--ciso",
        dest="risk_approver",
        metavar="EMAIL",
        help="Optional Risk Approver / CISO email to provision with approval permissions during --create-audit.",
    )
    parser.add_argument(
        "--risk-approver-role",
        choices=["ciso", "approver", "global_ciso"],
        default="ciso",
        help="Role profile granted to --risk-approver / --grant-risk-approver: 'ciso' (Domain manager + Approver, default), 'approver' (Domain Approver only), or 'global_ciso' (Global Analyst + Global Approver).",
    )
    parser.add_argument(
        "--grant-risk-approver",
        metavar="EMAIL",
        help="Create (if missing) a user and grant them CISO / Risk Approver permissions in CISO Assistant for --domain (or default folder).",
    )
    parser.add_argument(
        "--list-risk-approvers",
        action="store_true",
        help="List users eligible to approve Risk Acceptances in --domain (or default folder).",
    )
    parser.add_argument(
        "--ra-expiry",
        metavar="YYYY-MM-DD",
        help="Optional expiration date (YYYY-MM-DD) for --create-risk-acceptance.",
    )
    parser.add_argument(
        "--ra-justification",
        metavar="TEXT",
        help="Written business justification (max 500 chars) for --create-risk-acceptance.",
    )
    parser.add_argument(
        "--ra-description",
        metavar="TEXT",
        help="Optional detailed description for --create-risk-acceptance.",
    )
    parser.add_argument(
        "--ra-submit",
        action="store_true",
        help="Immediately submit the Risk Acceptance for approver review upon creation.",
    )
    parser.add_argument(
        "--ra-accept",
        action="store_true",
        help="Immediately submit and accept the Risk Acceptance upon creation (requires approver permissions).",
    )
    parser.add_argument(
        "--risk-acceptance-action",
        metavar="ACCEPTANCE_ID",
        help="Execute a lifecycle action on an existing Risk Acceptance UUID (requires --ra-action).",
    )
    parser.add_argument(
        "--ra-action",
        choices=["submit", "accept", "reject", "revoke", "draft", "delete"],
        help="Workflow action to perform with --risk-acceptance-action.",
    )
    args = parser.parse_args()

    if args.log_level:
        utils.set_log_level(args.log_level)

    if args.web:
        from web import create_app
        import webbrowser
        browser_host = "127.0.0.1" if args.web_host in ("0.0.0.0", "::") else args.web_host
        url = f"http://{browser_host}:{args.web_port}"
        print("\n" + "=" * 80)
        print("           CISO ASSISTANT - WEB UI & ORCHESTRATION CONSOLE")
        print(f" Listening on: {url} (bound to {args.web_host}:{args.web_port})")
        print(f" Auth mode:    {args.web_auth_mode} (per-user CISO Assistant session: local & Entra ID SSO)")
        print(" Via Caddy:    https://localhost:8443/orchestrator/")
        print(" Press Ctrl+C to terminate the web server")
        print("=" * 80 + "\n")
        if args.web_open:
            try:
                webbrowser.open(url)
            except Exception:
                pass
        web_mgr = (
            ExamplesManager(
                folder_name=args.domain if args.domain else EXAMPLE_FOLDER_NAME,
                governance_mode=args.governance_mode,
            )
            if args.governance_mode or args.domain
            else None
        )
        web_app = create_app(
            {
                "AUTH_MODE": args.web_auth_mode,
                "TRUST_PROXY_HOST": args.web_trust_proxy_host,
            },
            manager=web_mgr,
        )
        web_app.run(host=args.web_host, port=args.web_port, debug=False)
        return

    if args.pipeline:
        run_pipeline()
        return

    manager = ExamplesManager(
        folder_name=args.domain if args.domain else EXAMPLE_FOLDER_NAME,
        governance_mode=args.governance_mode,
    )

    # CLI mode
    if args.offline:
        run_offline_simulation()
        return

    if args.status:
        show_status(manager, wait_seconds=args.wait)
        return

    if args.status_nis2:
        status_nis2_ui(domain_name=args.domain)
        return

    if args.provision_nis2:
        provision_nis2_ui(domain_name=args.domain)
        return

    if args.list_domains:
        list_domains_ui(manager)
        return

    if args.create_domain is not None:
        create_domain_ui(
            manager,
            name=args.create_domain if args.create_domain else None,
            description=args.description,
            parent_domain=args.parent_domain,
            interactive=(not bool(args.create_domain)),
        )
        return

    if args.list_backups:
        list_backups_ui(manager)
        return

    if args.list_stored_libraries:
        list_stored_libraries_ui(manager, query=args.query)
        return

    if args.load_framework:
        load_framework_ui(
            manager,
            target=args.load_framework,
            backup_type=args.backup_before_load,
            force_reload=args.force_reload,
        )
        return

    if args.unload_framework:
        unload_framework_ui(
            manager,
            target=args.unload_framework,
            backup_type=args.backup_before_load,
        )
        return

    if args.diff_snapshots:
        snap_a = args.diff_snapshots[0]
        snap_b = args.diff_snapshots[1] if len(args.diff_snapshots) > 1 else "live"
        diff_ui(manager, snap_a, snap_b)
        return

    if args.backup:
        backup_ui(manager, backup_type=args.backup, notes=args.notes, framework=args.framework)
        return

    if args.restore:
        restore_ui(manager, file_path=args.restore, dry_run=args.dry_run)
        return

    if args.select_groups:
        ig_list = [g.strip() for g in args.groups.split(",") if g.strip()] if args.groups else None
        select_audit_implementation_groups_ui(manager, app_name=args.select_groups, groups=ig_list, mode="replace")
        return

    if args.add_groups:
        ig_list = [g.strip() for g in args.groups.split(",") if g.strip()] if args.groups else None
        select_audit_implementation_groups_ui(manager, app_name=args.add_groups, groups=ig_list, mode="add")
        return

    if args.assign_groups:
        ig_list = [g.strip() for g in args.groups.split(",") if g.strip()] if args.groups else None
        assign_audit_implementation_groups_ui(manager, app_name=args.assign_groups, groups=ig_list, user=args.user)
        return

    if args.create_audit:
        ig_list = [g.strip() for g in args.groups.split(",") if g.strip()] if args.groups else None
        audit_call_kwargs = {
            "app_name": args.create_audit,
            "user_email": args.user,
            "framework_ref_or_name": args.framework,
        }
        if args.domain:
            audit_call_kwargs["domain_name"] = args.domain
        if ig_list is not None:
            audit_call_kwargs["implementation_groups"] = ig_list
        if args.control_owner:
            audit_call_kwargs["control_owner_email"] = args.control_owner
        if args.risk_approver:
            audit_call_kwargs["risk_approver_email"] = args.risk_approver
            audit_call_kwargs["risk_approver_role"] = args.risk_approver_role
        if getattr(args, "existing_app", False):
            audit_call_kwargs["existing_app"] = True
        if getattr(args, "audit_name", None):
            audit_call_kwargs["audit_name"] = args.audit_name
        if getattr(args, "new_audit", False):
            audit_call_kwargs["create_new_audit"] = True
        create_audit_demo_ui(
            manager,
            **audit_call_kwargs,
        )
        return

    if args.grant_risk_approver:
        grant_risk_approver_ui(
            manager,
            user_email=args.grant_risk_approver,
            domain_name=args.domain,
            role_profile=args.risk_approver_role,
        )
        return

    if args.list_risk_approvers:
        list_risk_approvers_ui(manager, domain_name=args.domain)
        return

    if args.generate_risks:
        generate_controls_and_risks_ui(manager, app_name=args.generate_risks, answers_source=args.answers, interactive=False)
        return

    if args.design_controls:
        ig_list = [g.strip() for g in args.groups.split(",") if g.strip()] if args.groups else None
        design_phase_controls_ui(
            manager,
            app_name=args.design_controls,
            framework_ref_or_name=args.framework,
            implementation_groups=ig_list,
            eta=args.eta,
            owner_email=args.control_owner or args.user,
        )
        return

    if args.check_design_gate:
        check_design_commitment_gate_ui(
            manager,
            app_name=args.check_design_gate,
            framework_ref_or_name=args.framework,
        )
        return

    if args.commit_controls:
        ctrl_ids = [x.strip() for x in args.control_ids.split(",") if x.strip()] if args.control_ids else None
        has_other_updates = any([
            args.control_status,
            args.eta,
            args.control_owner,
            args.user,
            args.commitment_notes,
            args.notes,
        ])
        effective_commitment_state = args.commitment_state
        if effective_commitment_state is None and not has_other_updates:
            effective_commitment_state = "committed"
        commit_design_controls_ui(
            manager,
            app_name=args.commit_controls,
            commitment_state=effective_commitment_state,
            status=args.control_status,
            control_ids=ctrl_ids,
            eta=args.eta,
            commitment_notes=args.commitment_notes or args.notes,
            owner_email=args.control_owner or args.user,
            framework_ref_or_name=args.framework,
        )
        return

    if args.evaluate_design:
        evaluate_design_phase_controls_ui(
            manager,
            app_name=args.evaluate_design,
            framework_ref_or_name=args.framework,
        )
        return

    if args.list_exceptions:
        list_design_security_exceptions_ui(manager, app_name=args.list_exceptions)
        return

    if args.create_exception:
        parsed_ctrl_ids = [
            c.strip() for c in str(getattr(args, "control_ids", "") or "").split(",") if c.strip()
        ]
        create_design_security_exception_ui(
            manager,
            app_name=args.create_exception,
            control_ids=parsed_ctrl_ids,
            name=args.exception_name or f"Phased Rollout Waiver for {args.create_exception}",
            expiration_date=args.exception_expiry or "",
            description=args.exception_reason or "",
            status=args.exception_status,
            severity=args.exception_severity,
            owner_email=getattr(args, "control_owner", None) or getattr(args, "owner", None) or getattr(args, "user", None),
            framework_ref_or_name=args.framework,
        )
        return

    if args.list_risk_acceptances:
        list_risk_acceptances_ui(manager, app_name=args.list_risk_acceptances)
        return

    if args.create_risk_acceptance:
        parsed_scenarios = [
            s.strip() for s in str(getattr(args, "ra_scenarios", "") or "").split(",") if s.strip()
        ]
        create_risk_acceptance_ui(
            manager,
            app_name=args.create_risk_acceptance,
            name=args.ra_name or "",
            scenario_ids=parsed_scenarios or None,
            approver_email=args.ra_approver or getattr(args, "control_owner", None) or getattr(args, "owner", None) or getattr(args, "user", None),
            expiry_date=args.ra_expiry,
            justification=args.ra_justification or "",
            description=args.ra_description or "",
            submit=bool(args.ra_submit),
            auto_accept=bool(args.ra_accept),
            grant_approver_role=not bool(args.no_grant_approver_role),
            approver_role_profile=args.ra_approver_role,
        )
        return

    if args.risk_acceptance_action:
        if not args.ra_action:
            print("[ERROR] --risk-acceptance-action requires --ra-action (submit|accept|reject|revoke|draft|delete).")
            return
        risk_acceptance_action_ui(
            manager,
            acceptance_id=args.risk_acceptance_action,
            action=args.ra_action,
        )
        return

    if args.check_go_live:
        check_go_live_readiness_ui(
            manager,
            app_name=args.check_go_live,
            framework_ref_or_name=args.framework,
            strict=args.strict_gate,
            conditional_max_eta_days=args.conditional_max_eta_days,
        )
        return

    if args.promote_to_production:
        promote_to_production_ui(
            manager,
            app_name=args.promote_to_production,
            framework_ref_or_name=args.framework,
            force=args.force,
            dry_run=args.dry_run,
            activate_tracks=args.activate_tracks,
            strict=args.strict_gate,
            conditional_max_eta_days=args.conditional_max_eta_days,
        )
        return

    if args.create:
        create_call_kwargs = {
            "target": args.create,
            "framework_ref_or_name": args.framework,
        }
        if args.domain:
            create_call_kwargs["domain_name"] = args.domain
        create_examples_ui(
            manager,
            **create_call_kwargs,
        )
        return

    if args.link_controls:
        link_controls_ui(manager, target=args.link_controls)
        return

    if args.remove:
        remove_examples_ui(manager, target=args.remove, auto_confirm=args.yes)
        return

    # No CLI args provided -> launch interactive menu
    interactive_menu(manager)


if __name__ == "__main__":
    main()
