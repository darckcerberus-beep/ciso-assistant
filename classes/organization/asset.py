"""Asset models, management, and CIA security objective mappings.

Assets represent IT/business resources (applications, infrastructure, processes) in the organization.
In this workflow:
- Missing assets are automatically created for each perimeter (type="PR", primary asset).
- Assets inherit the default assignee of the perimeter as their owner.
- Security objectives (Confidentiality, Integrity, Availability) are updated based on audit question answers.
"""

import logging

from .. import utils


class Asset:
    """Represents a single organization asset and its security objectives."""

    def __init__(self, json_asset):
        self.json_object = json_asset

    def get_json(self):
        return self.json_object

    def get_name(self):
        return self.json_object.get('name', '')

    def get_id(self):
        return self.json_object.get('id', '')

    def get_asset_type(self):
        return self.json_object.get('type', '')

    def get_lifecycle_stage(self):
        """Return normalized asset lifecycle stage name (e.g. 'planned', 'implementing', 'active') or None."""
        raw = self.json_object.get('lifecycle_stage')
        if isinstance(raw, dict):
            return raw.get('name') or raw.get('str') or raw.get('id')
        return str(raw) if raw else None

    def get_lifecycle_stage_id(self):
        """Return the Terminology UUID of the asset lifecycle stage, if set."""
        raw = self.json_object.get('lifecycle_stage')
        if isinstance(raw, dict):
            return raw.get('id')
        return str(raw) if raw else None

    def set_lifecycle_stage(self, stage_id):
        """Update the asset's lifecycle_stage Terminology UUID via PATCH."""
        if not stage_id:
            return self.json_object

        response = utils.get_return(
            f"/api/assets/{self.get_id()}/",
            method="PATCH",
            payload={"lifecycle_stage": stage_id},
            log_errors=False,
        )
        if isinstance(response, dict) and not response.get("error"):
            self.json_object = response
        else:
            utils.log(
                f"Failed to update lifecycle_stage for asset '{self.get_name()}': {response}",
                level=logging.WARNING,
            )
        return response

    def get_owner(self):
        return self.json_object.get('owner', '')

    def get_owner_ids(self):
        """Return identifiers for users assigned as asset owners."""
        owners = self.get_owner()
        if not isinstance(owners, list):
            return []
        return [owner.get('id', '') if isinstance(owner, dict) else owner for owner in owners]

    def set_owner_if_missing(self, owner_id):
        """Assign an owner only when no owner is already configured."""
        if not owner_id or self.get_owner_ids():
            return self.json_object

        response = utils.get_return(
            f"/api/assets/{self.get_id()}/",
            method="PATCH",
            payload={"owner": [owner_id]},
            log_errors=False,
        )
        if isinstance(response, dict) and not response.get("error"):
            self.json_object = response
        return response

    def get_folder(self):
        return self.json_object.get('folder', '')

    def get_folder_id(self):
        folder = self.json_object.get('folder', {})
        if isinstance(folder, dict):
            return folder.get('id', '') or ''
        return str(folder) if folder else ''

    def get_max_security_objective(self):
        """Compute the maximum security objective value across all criteria."""
        max_objective = 0
        raw_so = self.json_object.get('security_objectives')
        if not raw_so:
            return 0
        if isinstance(raw_so, dict):
            objectives = raw_so.get('objectives') if 'objectives' in raw_so else raw_so
            if isinstance(objectives, dict):
                for entry in objectives.values():
                    if isinstance(entry, dict):
                        if entry.get('is_enabled', True) and isinstance(entry.get('value'), (int, float)):
                            max_objective = max(max_objective, entry['value'])
                    elif isinstance(entry, (int, float)):
                        max_objective = max(max_objective, entry)
            return max_objective
        if isinstance(raw_so, list):
            for so_item in raw_so:
                if isinstance(so_item, dict):
                    for o_val in so_item.values():
                        if isinstance(o_val, (int, float)):
                            max_objective = max(max_objective, o_val)
        return max_objective

    def get_security_objectives(self):
        return self.json_object.get('security_objectives', '')

    def print_security_objectives(self):
        utils.log(str(self.get_security_objectives()))

    def set_security_objective(self, criteria, value):
        """Update a specific security objective (e.g., confidentiality, integrity, availability)."""
        current_security_objectives_list = self.json_object.get('security_objectives', [])
        utils.log(f"Existing security_objectives: {current_security_objectives_list}")
        security_objectives = {"objectives": {}}
        # Build the new security_objectives structure preserving existing values
        if isinstance(current_security_objectives_list, list):
            for exisiting_so in current_security_objectives_list:
                if isinstance(exisiting_so, dict):
                    for existing_criteria, existing_value in exisiting_so.items():
                        val = existing_value - 1 if isinstance(existing_value, int) and existing_value > 0 else existing_value
                        security_objectives["objectives"][existing_criteria] = {"value": val, "is_enabled": True}
        elif isinstance(current_security_objectives_list, dict) and "objectives" in current_security_objectives_list:
            existing_obj = current_security_objectives_list.get("objectives")
            if isinstance(existing_obj, dict):
                security_objectives["objectives"] = dict(existing_obj)

        security_objectives["objectives"][criteria] = {"value": value, "is_enabled": True}

        payload = {'security_objectives': {'objectives': security_objectives["objectives"]}}
        utils.log(f"Updated security_objectives: {payload}")
        result = utils.get_return(
            f"/api/assets/{self.get_id()}/",
            method="PATCH",
            payload=payload
        )
        if result and (not isinstance(result, dict) or not result.get("error")):
            refreshed = utils.get_return(f"/api/assets/{self.get_id()}/")
            if isinstance(refreshed, dict) and not refreshed.get("error"):
                self.json_object = refreshed
            elif isinstance(result, dict) and not result.get("error"):
                self.json_object = result
        else:
            utils.log(f"Failed to update security objective: {result}", level=logging.ERROR)

    def print_json(self):
        utils.log(str(self.json_object))

    def print_name(self):
        utils.log(f"Name: {self.get_name()}")

    def print_id(self):
        utils.log(f"ID: {self.get_id()}")

    def print_asset_type(self):
        utils.log(f"Asset Type: {self.get_asset_type()}")

    def print_owner(self):
        utils.log(f"Owner: {self.get_owner()}")

    def print_folder(self):
        utils.log(f"Folder: {self.get_folder()}")


class AssetDict:
    """Handles collections of assets and synchronization with perimeters."""

    def __init__(self):
        self._lifecycle_stage_map = None
        self.reload()

    def reload(self):
        """Reload all assets from API."""
        self._lifecycle_stage_map = None
        self.assets = []
        for a in utils.get_all_results("/api/assets/", force_reload=True):
            if not isinstance(a, dict):
                continue
            self.assets.append(Asset(a))

    def get_lifecycle_stage_map(self, force_reload=False):
        """Return mapping of assetLifecycleStage terminology names to UUIDs.

        CISO Assistant stores Asset lifecycle stages as built-in Terminology records
        under ``field_path='assetLifecycleStage'`` (e.g. ``planned``, ``implementing``,
        ``active``, ``phasing_out``, ``retired``, ``archived``).
        """
        if self._lifecycle_stage_map is not None and not force_reload:
            return self._lifecycle_stage_map

        stage_map = {}
        had_error = False
        try:
            terminologies = utils.get_all_results("/api/terminologies/", force_reload=force_reload) or []
            for item in terminologies:
                if not isinstance(item, dict):
                    continue
                if item.get("field_path") in ("assetLifecycleStage", "asset_lifecycle_stage", "asset.lifecycle_stage"):
                    name = str(item.get("name") or "").strip().lower()
                    tid = item.get("id")
                    if name and tid:
                        stage_map[name] = tid
        except Exception as exc:
            had_error = True
            utils.log(f"Unable to fetch assetLifecycleStage terminologies: {exc}", level=logging.WARNING)

        if stage_map or not had_error:
            self._lifecycle_stage_map = stage_map if stage_map else None
        return stage_map

    def resolve_lifecycle_stage_id(self, stage_name_or_id):
        """Resolve a lifecycle stage name (e.g. 'active') or UUID to its Terminology UUID."""
        if not stage_name_or_id:
            return None
        val = str(stage_name_or_id).strip()
        if not val:
            return None
        stage_map = self.get_lifecycle_stage_map()
        lower = val.lower()
        if lower in stage_map:
            return stage_map[lower]
        if val in stage_map.values():
            return val
        return None

    def get_asset_by_id(self, asset_id):
        """Return the Asset object matching ``asset_id``, or None."""
        for a in self.assets:
            if a.get_id() == asset_id:
                return a
        return None

    def set_asset_lifecycle_stage(self, asset_id, stage_name_or_id):
        """Set the lifecycle_stage on an asset by ID using a stage name or Terminology UUID.

        Returns True when updated (or already matching), False otherwise.
        """
        if not asset_id or not stage_name_or_id:
            return False
        stage_id = self.resolve_lifecycle_stage_id(stage_name_or_id)
        if not stage_id:
            utils.log(
                f"Asset lifecycle stage '{stage_name_or_id}' not found in CISO Assistant terminologies; skipping.",
                level=logging.WARNING,
            )
            return False

        asset = self.get_asset_by_id(asset_id)
        if asset:
            if asset.get_lifecycle_stage_id() == stage_id:
                return True
            res = asset.set_lifecycle_stage(stage_id)
            return isinstance(res, dict) and not res.get("error")

        res = utils.get_return(
            f"/api/assets/{asset_id}/",
            method="PATCH",
            payload={"lifecycle_stage": stage_id},
            log_errors=False,
        )
        return isinstance(res, dict) and not res.get("error")

    def create_asset(self, name, asset_type, folder, owner_id=None, lifecycle_stage=None):
        """Create a new asset in ``folder`` if it does not already exist in that folder."""
        for a in self.assets:
            if a.get_name() == name and (not folder or not a.get_folder_id() or a.get_folder_id() == str(folder)):
                utils.log("Asset already exists")
                if lifecycle_stage:
                    self.set_asset_lifecycle_stage(a.get_id(), lifecycle_stage)
                return a

        if folder:
            folder_check = utils.get_return(f"/api/folders/{folder}/", log_errors=False)
            if isinstance(folder_check, dict) and folder_check.get("error") == 404:
                utils.log("Folder does not exist", level=logging.WARNING)
                created_folder = utils.get_return("/api/folders/", method="POST", payload={'name': folder})
                if isinstance(created_folder, dict) and created_folder.get("id"):
                    folder = created_folder["id"]
        payload = {'name': name, 'type': asset_type, 'folder': folder}
        if owner_id:
            payload['owner'] = [owner_id]
        if lifecycle_stage:
            stage_id = self.resolve_lifecycle_stage_id(lifecycle_stage)
            if stage_id:
                payload['lifecycle_stage'] = stage_id
        res = utils.get_return("/api/assets/", method="POST", payload=payload)
        if isinstance(res, dict) and res.get("error") and "owner" in str(res.get("details", "")):
            payload.pop('owner', None)
            res = utils.get_return("/api/assets/", method="POST", payload=payload)
        if isinstance(res, dict) and res.get("error") and "lifecycle_stage" in str(res.get("details", "")):
            payload.pop('lifecycle_stage', None)
            res = utils.get_return("/api/assets/", method="POST", payload=payload)
        if not isinstance(res, dict) or res.get("error"):
            utils.log(f"Failed to create asset '{name}': {res}", level=logging.ERROR)
            return None
        self.reload()
        return Asset(res)

    def create_missing_assets(self, perimeter_dict):
        """Ensure each perimeter has an associated primary asset in the same folder."""
        utils.log("Creating missing assets...")
        for p in perimeter_dict.get_perimeters():
            p_folder = p.get_folder_id() if hasattr(p, "get_folder_id") else p.get_folder_uuid()
            exists = any(
                a.get_name() == p.get_name() and (not p_folder or not a.get_folder_id() or a.get_folder_id() == p_folder)
                for a in self.assets
            )
            if not exists:
                utils.log(f"Creating asset: {p.get_name()}")
                payload = {
                    'name': p.get_name(),
                    'type': 'PR',
                    'folder': p_folder,
                }
                owner_id = p.get_default_assignee_id()
                if owner_id:
                    payload['owner'] = [owner_id]
                asset = utils.get_return("/api/assets/", method="POST", payload=payload)
                if asset and (not isinstance(asset, dict) or not asset.get("error")):
                    utils.log(f"Asset created: {p.get_name()}", level=logging.INFO)
                else:
                    utils.log(f"Failed to create asset for perimeter {p.get_name()}: {asset}", level=logging.ERROR)
            else:
                utils.log(f"Asset already exists: {p.get_name()}")
        self.reload()

    def synchronize_asset_owners(self, perimeter_dict):
        """Sync perimeter owner assignments to the corresponding assets in the same folder."""
        updated = False
        for perimeter in perimeter_dict.get_perimeters():
            owner_id = perimeter.get_default_assignee_id()
            p_folder = perimeter.get_folder_uuid() if hasattr(perimeter, "get_folder_uuid") else ""
            for asset in self.assets:
                if asset.get_name() != perimeter.get_name() or asset.get_owner_ids():
                    continue
                if p_folder and asset.get_folder_id() and asset.get_folder_id() != p_folder:
                    continue
                asset.set_owner_if_missing(owner_id)
                updated = True
        if updated:
            self.reload()

    def get_asset_id_from_perimeter_name(self, name, folder_id=None):
        for a in self.assets:
            if a.get_name() == name:
                if folder_id and a.get_folder_id() and a.get_folder_id() != str(folder_id):
                    continue
                return a.get_id()
        return None

    def get_asset_id_from_perimeter_id(self, perimeter_id, perimeter_dict=None):
        if perimeter_dict:
            perimeter_name = perimeter_dict.get_name_from_id(perimeter_id)
            folder_id = perimeter_dict.get_folder_uuid_from_perimeter_id(perimeter_id) if hasattr(perimeter_dict, "get_folder_uuid_from_perimeter_id") else None
            return self.get_asset_id_from_perimeter_name(perimeter_name, folder_id=folder_id)
        for a in self.assets:
            if a.get_folder_id() == perimeter_id or a.get_name() == perimeter_id:
                return a.get_id()
        return None

    def get_assets(self):
        return self.assets

    def get_owner_ids_for_assets(self, asset_ids):
        """Return unique owner IDs for the supplied asset IDs."""
        selected_asset_ids = set(asset_ids)
        owner_ids = []
        for asset in self.assets:
            if asset.get_id() in selected_asset_ids:
                owner_ids.extend(asset.get_owner_ids())
        return list(dict.fromkeys(owner_ids))

    def check_asset_from_name(self, name):
        for a in self.assets:
            if a.get_name() == name:
                return True
        return False


    def print_assets(self):
        for a in self.assets:
            a.print_json()
            utils.log("Risk Impact: " + str(a.get_max_security_objective()))
    def update_asset_criticality(self, asset_id, criteria, value):
        for a in self.assets:
            if a.get_id() == asset_id:
                a.set_security_objective(criteria, value)
        self.reload()
    def print_asset_security_objectives(self):
        for a in self.assets:
            utils.log(f"Asset: {a.get_name()}")
            a.print_security_objectives()

    def delete_asset(self, asset_id):
        """Delete an asset by UUID."""
        utils.log(f"Deleting asset ID: {asset_id}", level=logging.INFO)
        response = utils.get_return(f"/api/assets/{asset_id}/", method="DELETE")
        if response is True or (isinstance(response, dict) and not response.get("error")):
            self.assets = [a for a in self.assets if a.get_id() != asset_id]
            utils.log(f"Successfully deleted asset ID: {asset_id}", level=logging.INFO)
            return True
        utils.log(f"Failed to delete asset ID {asset_id}: {response}", level=logging.ERROR)
        return False
