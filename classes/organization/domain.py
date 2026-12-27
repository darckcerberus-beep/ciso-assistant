"""Domain and folder management models with criticality mappings.

Domains (represented as folders in the API) organize perimeters, assessments, and controls
into hierarchical business units or domains.
"""

import logging
from pathlib import Path

from .. import utils

# Mapping for data classification criticality levels (Confidentiality, Integrity, Availability)
criticality_mapping: dict = {
    "confidentiality": {},
    "integrity": {},
    "availability": {},
    "quantity_multiplier": {},
}

# Dynamically load and merge mappings from framework files in YML directory
_yml_dir = Path(__file__).parent.parent.parent / "YML"
if _yml_dir.exists():
    for _cat_path in sorted(_yml_dir.glob("*.y*ml")):
        try:
            _cat_fw = utils.load_yaml_file(str(_cat_path))
            _cm = _cat_fw.get("criticality_mapping", {}) if isinstance(_cat_fw, dict) else {}
            for _k in ("confidentiality", "integrity", "availability", "quantity_multiplier"):
                if _k in _cm and isinstance(_cm[_k], dict):
                    criticality_mapping.setdefault(_k, {}).update(_cm[_k])
        except Exception:
            pass


class Domain:
    """Represents an organizational domain/folder."""

    def __init__(self, json_domain):
        self.json_object = json_domain

    def get_name(self):
        return self.json_object.get('name', '')

    def get_id(self):
        return self.json_object.get('id', '')

    def get_description(self):
        return self.json_object.get('description', '') or ''

    def get_parent_folder(self):
        return self.json_object.get('parent_folder')

    def print_name(self):
        utils.log(f"Name: {self.get_name()}")

    def print_id(self):
        utils.log(f"ID: {self.get_id()}")

    def print_description(self):
        utils.log(f"Description: {self.get_description()}")


class DomainDict:
    """Collection of organization domains/folders."""

    def __init__(self):
        self.reload()

    def reload(self):
        """Reload all folders/domains from the API."""
        self.domains = [Domain(d) for d in utils.get_all_results("/api/folders/", force_reload=True)]

    def get_domains(self):
        return self.domains
    def print_domains(self):
        for d in self.domains:
            d.print_name()
            d.print_id()
    def get_id_from_name(self, name):
        for d in self.domains:
            if d.get_name() == name:
                return d.get_id()
        return None
    def get_name_from_id(self, id):
        for d in self.domains:
            if d.get_id() == id:
                return d.get_name()
        return None

    def get_domain_by_name(self, name):
        """Retrieve Domain object by name."""
        for d in self.domains:
            if d.get_name() == name:
                return d
        return None

    def get_domain_by_id(self, domain_id):
        """Retrieve Domain object by ID."""
        for d in self.domains:
            if d.get_id() == domain_id:
                return d
        return None

    def create_domain(self, name, description=None, parent_folder_id=None, create_iam_groups=True):
        """Create a new domain/folder in CISO Assistant.

        Args:
            name: Name of the domain/folder.
            description: Optional description for the domain.
            parent_folder_id: Optional UUID of the parent domain/folder.
            create_iam_groups: Whether to automatically provision IAM groups (default: True).

        Returns:
            Dict containing created or existing folder data, or None on failure.
        """
        # Check if the domain already exists under the same parent_folder
        for d in self.domains:
            if d.get_name() == name:
                existing_parent = d.get_parent_folder()
                existing_parent_id = existing_parent.get("id") if isinstance(existing_parent, dict) else existing_parent
                if parent_folder_id and existing_parent_id and str(existing_parent_id) != str(parent_folder_id):
                    continue
                if parent_folder_id and not existing_parent_id:
                    continue
                utils.log(f"Domain '{name}' already exists.")
                return d.json_object if hasattr(d, "json_object") else {"id": d.get_id(), "name": d.get_name()}

        payload = {'name': name, 'create_iam_groups': create_iam_groups}
        if description:
            payload['description'] = description
        if parent_folder_id:
            payload['parent_folder'] = parent_folder_id

        result = utils.get_return("/api/folders/", method="POST", payload=payload)
        utils.log(f"Result: {result}")
        if result and (not isinstance(result, dict) or not result.get("error")):
            utils.log(f"Domain '{name}' created successfully.")
            self.reload()
            return result
        else:
            utils.log(f"Failed to create domain '{name}': {result}", level=logging.ERROR)
            return None

    def upsert_folder(self, name):
        # Check if the folder already exists
        for d in self.domains:
            if d.get_name() == name:
                utils.log(f"Folder '{name}' already exists.")
                return d.json_object if hasattr(d, "json_object") else {"id": d.get_id(), "name": d.get_name()}
        # If the folder does not exist, create it
        payload = {'name': name, "create_iam_groups": True}
        result = utils.get_return("/api/folders/", method="POST", payload=payload)
        utils.log(f"Result: {result}")
        if result and (not isinstance(result, dict) or not result.get("error")):
            utils.log(f"Folder '{name}' created successfully.")
            self.reload()
            return result
        else:
            utils.log(f"Failed to create folder '{name}': {result}", level=logging.ERROR)
            return None

    def upsert_folder_from_json(self, folder_dict):
        folders = (folder_dict.get('domains') or []) if isinstance(folder_dict, dict) else []
        utils.log(f"Upserting folders from JSON: {folders}")
        for folder in folders:
            if not isinstance(folder, dict):
                utils.log(f"Invalid folder entry (expected dict): {folder}", level=logging.WARNING)
                continue
            folder_name = folder.get('name')
            if folder_name:
                self.upsert_folder(folder_name)
            else:
                utils.log("Folder name is missing in the provided JSON.", level=logging.WARNING)
