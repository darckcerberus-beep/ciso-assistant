from pathlib import Path
from .. import utils

_YAML_REFERENCE_CONTROLS = None


def _get_yaml_reference_controls():
    """Load and index all reference controls declared in local YAML library files."""
    global _YAML_REFERENCE_CONTROLS
    if _YAML_REFERENCE_CONTROLS is not None:
        return _YAML_REFERENCE_CONTROLS

    yaml_controls = {}
    base_dir = Path(__file__).resolve().parent.parent.parent
    yml_dir = base_dir / "YML"
    candidate_files = (
        sorted(yml_dir.glob("*.yml")) + sorted(yml_dir.glob("*.yaml"))
        if yml_dir.exists()
        else []
    )
    for yf in candidate_files:
        if not yf.exists():
            continue
        try:
            data = utils.load_yaml_file(str(yf))
            for c in (data.get("objects") or {}).get("reference_controls") or []:
                if not isinstance(c, dict):
                    continue
                c_urn = c.get("urn")
                if isinstance(c_urn, str) and c_urn:
                    yaml_controls.setdefault(c_urn, c)
                    urn_suffix = c_urn.rsplit(":", 1)[-1]
                    yaml_controls.setdefault(urn_suffix, c)
                c_ref = c.get("ref_id")
                if isinstance(c_ref, str) and c_ref:
                    yaml_controls.setdefault(c_ref, c)
                c_name = c.get("name")
                if isinstance(c_name, str) and c_name:
                    yaml_controls.setdefault(c_name, c)
        except Exception:
            pass

    _YAML_REFERENCE_CONTROLS = yaml_controls
    return _YAML_REFERENCE_CONTROLS


class ReferenceControlDict:
    """Dictionary of reference controls."""

    def __init__(self):
        """Initialize and load all reference controls."""
        self.reload()

    def reload(self):
        """Reload all reference controls from the API."""
        self.controls = [ReferenceControl(c) for c in utils.get_all_results("/api/reference-controls/", force_reload=True)]

    def get_controls(self):
        """Return all controls."""
        return self.controls

    def print_controls(self):
        """Print all control names and IDs."""
        for c in self.controls:
            c.print_name()
            c.print_id()

    def get_control_from_id(self, control_id):
        """Get ReferenceControl instance by ID, URN, ref_id, or name.

        Args:
            control_id: The control ID, URN, ref_id, or name to search for

        Returns:
            ReferenceControl if found, None otherwise
        """
        if not control_id:
            return None
        if isinstance(control_id, dict):
            control_id = control_id.get("id") or control_id.get("urn") or control_id.get("ref_id") or control_id.get("name")
            if not control_id:
                return None
        control_id_str = str(control_id)
        controls_iter = self.controls.values() if isinstance(self.controls, dict) else self.controls

        # 1. Match by UUID id
        for c in controls_iter:
            if c.get_id() == control_id_str:
                return c

        # 2. Match by URN
        for c in controls_iter:
            if c.get_urn() == control_id_str:
                return c

        # 3. Match by ref_id
        for c in controls_iter:
            if c.get_ref_id() == control_id_str:
                return c

        # 4. Match by name
        for c in controls_iter:
            if c.get_name() == control_id_str:
                return c

        # 5. Match live API controls by URN suffix BEFORE falling back to UUID-less YAML metadata
        control_suffix = control_id_str.rsplit(":", 1)[-1] if ":" in control_id_str else control_id_str
        for c in controls_iter:
            c_urn = c.get_urn() or ""
            if (c_urn and c_urn.rsplit(":", 1)[-1] == control_suffix) or c.get_ref_id() == control_suffix:
                return c

        # 6. Fallback: YAML definition (only when no live API control matched)
        yaml_map = _get_yaml_reference_controls()
        if control_id_str in yaml_map:
            return ReferenceControl(yaml_map[control_id_str])
        if control_suffix in yaml_map:
            return ReferenceControl(yaml_map[control_suffix])

        return None

    def get_name_from_id(self, control_id):
        """Get control name by ID.

        Args:
            control_id: The control ID to search for

        Returns:
            Control name if found, None otherwise
        """
        ctrl = self.get_control_from_id(control_id)
        if ctrl:
            return ctrl.get_name()
        return None


class ReferenceControl:
    """Represents a reference control."""

    def __init__(self, json_control):
        """Initialize with control data."""
        self.json_object = dict(json_control) if isinstance(json_control, dict) else {}
        self._enrich_with_yaml()

    def _enrich_with_yaml(self):
        """Enrich API control data with recurrence and task definitions from YAML."""
        yaml_map = _get_yaml_reference_controls()
        urn = self.get_urn()
        ref_id = self.get_ref_id()
        name = self.get_name()

        match = None
        if urn and urn in yaml_map:
            match = yaml_map[urn]
        elif ref_id and ref_id in yaml_map:
            match = yaml_map[ref_id]
        elif urn and urn.rsplit(":", 1)[-1] in yaml_map:
            match = yaml_map[urn.rsplit(":", 1)[-1]]
        elif name and name in yaml_map:
            match = yaml_map[name]

        if match:
            import copy
            for k in ("is_recurrent", "cadence", "task"):
                if k in match and k not in self.json_object:
                    self.json_object[k] = copy.deepcopy(match[k])

    def get_name(self):
        """Return the control name."""
        return self.json_object.get('name', '')

    def get_id(self):
        """Return the control ID."""
        return self.json_object.get('id', '')

    def get_urn(self):
        """Return the control URN."""
        return self.json_object.get('urn', '')

    def get_ref_id(self):
        """Return the control ref_id."""
        return self.json_object.get('ref_id', '')

    def get_json(self):
        """Return the raw control dictionary."""
        return self.json_object

    def is_recurrent(self):
        """Return whether this control is recurrent."""
        return self.json_object.get('is_recurrent', False)

    def get_task(self):
        """Return the task configuration if defined."""
        return self.json_object.get('task')

    def print_name(self):
        """Print the control name."""
        utils.log(f"Name: {self.get_name()}")

    def print_id(self):
        """Print the control ID."""
        utils.log(f"ID: {self.get_id()}")
