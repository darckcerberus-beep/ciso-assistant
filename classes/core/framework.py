from pprint import pformat

from .. import utils


class Library:
    """Represents a single library object from the API."""

    def __init__(self, json_library):
        self.json_object = json_library

    def get_json(self):
        """Return the raw JSON payload for the library."""
        return self.json_object


class LibraryDict:
    """Handle a collection of libraries loaded from the API."""

    def __init__(self):
        # Log the start of the library loading process.
        utils.log("Loading libraries...")
        self.reload()

    def reload(self):
        """Reload all libraries from the API."""
        self.libraries = {}
        # CISO Assistant v4+ uses /api/stored-libraries/; fallback to /api/libraries/
        results = utils.get_all_results("/api/stored-libraries/", force_reload=True)
        if not results:
            results = utils.get_all_results("/api/libraries/", force_reload=True)
        for library in results:
            utils.log(
                f"Loading library: {library.get('name', '')} "
                f"(ID: {library.get('id', '')})"
            )
            self.libraries[library.get("id")] = Library(library)

    def get_libraries(self):
        """Return the dictionary of libraries keyed by ID."""
        return self.libraries

    def print_libraries(self):
        """Log each library payload for debugging purposes."""
        for library in self.libraries.values():
            utils.log(pformat(library.get_json()))


class Framework:
    """Represent a single framework object."""

    def __init__(self, json_framework):
        self.json_object = json_framework

    def get_name(self):
        return self.json_object.get("name", "")

    def get_id(self):
        return self.json_object.get("id", "")

    def print_name(self):
        utils.log(f"Name: {self.get_name()}")

    def print_id(self):
        utils.log(f"ID: {self.get_id()}")

    def print_json(self):
        utils.log(pformat(self.json_object))

    def get_risk_scenarios(self):
        objs = self.json_object.get("objects")
        if not isinstance(objs, dict):
            return []
        return objs.get("risk_scenarios") or []

    def get_risk_matrix(self):
        return self.json_object.get("risk_matrix") or []

    def get_library_id(self):
        lib = self.json_object.get("library")
        if isinstance(lib, dict):
            return lib.get("id", None)
        return str(lib) if lib else None

    def get_implementation_groups_definition(self):
        return self.json_object.get("implementation_groups_definition", [])


class FrameworkDict:
    """Handle a collection of frameworks loaded from the API."""

    def __init__(self):
        self.reload()

    def reload(self):
        """Reload all frameworks from the API."""
        self.frameworks = [Framework(f) for f in utils.get_all_results("/api/frameworks/", force_reload=True)]

    def get_frameworks(self):
        """Return the list of framework objects."""
        return self.frameworks

    def print_frameworks(self):
        """Log each framework name and ID."""
        for framework in self.frameworks:
            framework.print_name()
            framework.print_id()

    def print_framework_json(self):
        """Log the raw JSON for each framework."""
        for framework in self.frameworks:
            framework.print_json()

    def get_id_from_name(self, name):
        """Return a framework ID matching the given name."""
        for framework in self.frameworks:
            if framework.get_name() == name:
                return framework.get_id()
        return None

    def get_name_from_id(self, id):
        """Return the framework name matching the given ID."""
        for framework in self.frameworks:
            if framework.get_id() == id:
                return framework.get_name()
        return None

    def get_framework_by_identifier(self, identifier):
        """Return a framework matching the given ID, name, or ref_id."""
        if not identifier:
            return None
        target = str(identifier).strip().lower()
        for framework in self.frameworks:
            if str(framework.get_id()).strip().lower() == target:
                return framework
            if str(framework.get_name()).strip().lower() == target:
                return framework
            fw_json = framework.json_object if hasattr(framework, "json_object") else {}
            if str(fw_json.get("ref_id", "")).strip().lower() == target:
                return framework
            if str(fw_json.get("urn", "")).strip().lower() == target:
                return framework
            lib = fw_json.get("library")
            if isinstance(lib, dict):
                if str(lib.get("name", "")).strip().lower() == target:
                    return framework
                if str(lib.get("str", "")).strip().lower() == target:
                    return framework
                if str(lib.get("urn", "")).strip().lower() == target:
                    return framework
                if str(lib.get("ref_id", "")).strip().lower() == target:
                    return framework
        return None

    def has_framework(self, identifier):
        """Check if a framework matching the given identifier exists in CISO Assistant."""
        return self.get_framework_by_identifier(identifier) is not None

    def get_framework_by_ref_id(self, ref_id):
        """Return a framework matching the given ref_id."""
        return self.get_framework_by_identifier(ref_id)

    def get_risk_scenarios_from_id(self, id):
        """Return the risk scenarios for the framework matching the given ID."""
        for framework in self.frameworks:
            if framework.get_id() == id:
                return framework.get_risk_scenarios()
        return None

    def get_all_risk_scenarios(self):
        """Flatten all risk scenarios from all frameworks into a single list."""
        all_risk_scenarios = []
        for framework in self.frameworks:
            all_risk_scenarios.extend(framework.get_risk_scenarios())
        return all_risk_scenarios

    def print_all_risk_scenarios(self):
        """Log each risk scenario with description and scoring details."""
        for framework in self.frameworks:
            utils.log(f"Framework: {framework.get_name()}")
            for risk_scenario in framework.get_risk_scenarios():
                utils.log(
                    f"Risk Scenario: {risk_scenario.get('name', '')}\n"
                    f"Description: {risk_scenario.get('description', '')}"
                )
                utils.log(
                    f"Likelihood: {risk_scenario.get('likelihood', '')}\n"
                    f"Impact: {risk_scenario.get('impact', '')}\n"
                )

    def get_risk_matrix_from_id(self, id):
        """Return the risk matrix for the framework matching the given ID."""
        for framework in self.frameworks:
            if framework.get_id() == id:
                return framework.get_risk_matrix()
        return None

    def get_all_risk_matrices(self):
        """Return a list containing each framework's risk matrix."""
        all_risk_matrices = []
        for framework in self.frameworks:
            all_risk_matrices.append(framework.get_risk_matrix())
        return all_risk_matrices

    def print_all_risk_matrices(self):
        """Log each framework risk matrix."""
        for framework in self.frameworks:
            utils.log(f"Framework: {framework.get_name()}")
            utils.log("Risk Matrix:")
            for row in framework.get_risk_matrix():
                utils.log(pformat(row))

    def print_library_ids(self):
        """Compatibility wrapper: log the library ID for each framework."""
        for framework in self.frameworks:
            utils.log(f"Framework: {framework.get_name()}")
            utils.log(f"Library ID: {framework.get_library_id()}")

    def get_library_id_from_framework_id(self, framework_id):
        """Return the library ID associated with a framework ID."""
        for framework in self.frameworks:
            if framework.get_id() == framework_id:
                return framework.get_library_id()
        return None


class LibraryFile:
    """Represent a library definition loaded from a YAML file."""

    def __init__(self, filepath):
        self.filepath = filepath
        self.json_file = filepath
        self.json_object = utils.load_yaml_file(filepath)

    def get_name(self):
        return self.json_object.get("name", "")

    def get_id(self):
        return self.json_object.get("id", "")

    def get_version(self):
        """Return the framework/library integer version number."""
        return self.json_object.get("version", 1)

    def print_name(self):
        utils.log(f"Name: {self.get_name()}")

    def print_id(self):
        utils.log(f"ID: {self.get_id()}")

    def print_json(self):
        utils.log(pformat(self.json_object))

    def read(self):
        """Reload the JSON payload from the configured file path."""
        self.json_object = utils.load_yaml_file(self.json_file)

    def load_from_yaml_file(self, yaml_file):
        """Load and return a library definition from a YAML file."""
        return utils.load_yaml_file(yaml_file)

    def print_risk_scenario(self):
        """Log all risk scenarios declared in the local library definition."""
        risk_scenarios = self.json_object.get("objects", {}).get("risk_scenarios", [])
        for risk_scenario in risk_scenarios:
            utils.log(
                f"Risk Scenario: {risk_scenario.get('name', '')}\n"
                f"Description: {risk_scenario.get('description', '')}"
            )
            utils.log(
                f"Likelihood: {risk_scenario.get('likelihood', '')}\n"
                f"Impact: {risk_scenario.get('impact', '')}\n"
            )

    def get_risk_scenarios(self):
        """Return the risk scenarios contained in the current library definition."""
        objs = self.json_object.get("objects") if isinstance(self.json_object, dict) else None
        return (objs.get("risk_scenarios") or []) if isinstance(objs, dict) else []

    def get_vulnerabilities(self):
        """Return the vulnerabilities declared in the library definition."""
        objs = self.json_object.get("objects") if isinstance(self.json_object, dict) else None
        return (objs.get("vulnerabilities") or []) if isinstance(objs, dict) else []

    def get_threats(self):
        """Return the threats declared in the library definition."""
        objs = self.json_object.get("objects") if isinstance(self.json_object, dict) else None
        return (objs.get("threats") or []) if isinstance(objs, dict) else []

    def get_criticality_mapping(self):
        """Return the library's criticality mapping."""
        cm = self.json_object.get("criticality_mapping") if isinstance(self.json_object, dict) else None
        return cm if isinstance(cm, dict) else {}

    def get_quantity_multiplier_mapping(self):
        """Return the data classification quantity multiplier mapping."""
        criticality_mapping = self.get_criticality_mapping()
        if not isinstance(criticality_mapping, dict):
            return {}
        qm = criticality_mapping.get("quantity_multiplier")
        return qm if isinstance(qm, dict) else {}

    def get_impact_mapping(self):
        """Return the data classification mapping used to derive impact levels."""
        criticality_mapping = self.get_criticality_mapping()
        if not isinstance(criticality_mapping, dict):
            return {}

        impact_mapping = {}
        for objective in ("confidentiality", "integrity", "availability"):
            if objective in criticality_mapping and isinstance(criticality_mapping[objective], dict):
                impact_mapping.update(criticality_mapping[objective])
        return impact_mapping


class FrameworkFile(LibraryFile):
    """Backward-compatible alias for library-defining framework files."""

    pass

