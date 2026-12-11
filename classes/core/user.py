"""User, team, and actor identity models and management.

Handles API operations for:
- User accounts (authentication & email lookups).
- Teams/IAM groups.
- Actors (representatives/owners assignable to audits and controls).
"""

import logging
from .. import utils

LOGGER = logging.getLogger(__name__)


class User:
    """Represents a single system user."""

    def __init__(self, json_user):
        self.json_object = json_user

    def get_json(self):
        return self.json_object

    def get_full_name(self):
        return (self.json_object.get('first_name', '') + ' ' + self.json_object.get('last_name', '')).strip()

    def get_email(self):
        return self.json_object.get('email', '')

    def get_id(self):
        return self.json_object.get('id', '')

    def is_superuser(self) -> bool:
        """Check if user is a superuser."""
        return bool(self.json_object.get('is_superuser', False))

    def is_third_party(self) -> bool:
        """Check if user is marked as a third-party account."""
        return bool(self.json_object.get('is_third_party', False))

    def is_admin(self) -> bool:
        """Check if user has administrative privileges (superuser or administrator group)."""
        if self.is_superuser():
            return True
        user_groups = self.json_object.get('user_groups', [])
        for group in user_groups:
            name = group.get('str', '') if isinstance(group, dict) else str(group)
            if 'admin' in name.lower():
                return True
        return False


class UserDict:
    """Handles collections of users and lookup by name/email."""

    def __init__(self):
        self.reload()

    def reload(self):
        """Reload all users from the API."""
        self.users = [User(u) for u in utils.get_all_results("/api/users/", force_reload=True)]

    def get_users(self):
        return self.users
    def print_users(self):
        print("Users:")
        for u in self.users:
            print(f"Full Name: {u.get_full_name()}")
            print(f"Email: {u.get_email()}")
            print(f"ID: {u.get_id()}")
    def get_id_from_name(self, name):
        for u in self.users:
            if u.get_full_name() == name:
                return u.get_id()
        return None
    def get_id_from_email(self, email):
        for u in self.users:
            if u.get_email() == email:
                return u.get_id()
        return None    
    def get_name_from_id(self, id):
        for u in self.users:
            if u.get_id() == id:
                return u.get_full_name()
        return None
    def get_name_from_email(self, email):
        for u in self.users:
            if u.get_email() == email:
                return u.get_full_name()
        return None
    def upsert_user(self, first_name, last_name, email,group):
        # Check if the user already exists
        for u in self.users:
            if u.get_email() == email:
                print(f"User '{email}' already exists.")
                return u
        # Check if the team exists
        team_dict = TeamDict()
        team_id = team_dict.get_id_from_name(group)
        if team_id is None:
            print(f"Team '{group}' does not exist. Creating it.")
            team_dict.upsert_team(group)
            team_id = team_dict.get_id_from_name(group)

        # If the user does not exist, create it
        payload = {'first_name': first_name, 'last_name': last_name, 'email': email, 'team': team_id}
        result = utils.get_return("/api/users/", method="POST", payload=payload)
        print(f"Result: {result}")
        if result and (not isinstance(result, dict) or not result.get("error")):
            print(f"User '{email}' created successfully.")
            self.reload()
            return result
        else:
            print(f"Failed to create user '{email}': {result}")
            return None

    def get_user_by_id(self, user_id):
        """Retrieve User instance by UUID."""
        for u in self.users:
            if u.get_id() == user_id:
                return u
        return None

    def get_user_by_email(self, email):
        """Retrieve User instance by email address."""
        norm_email = (email or "").strip().lower()
        for u in self.users:
            if u.get_email().strip().lower() == norm_email:
                return u
        return None

    def is_protected_user(self, user_id=None, email=None) -> bool:
        """Check if a user is an administrator, superuser, or internal (non-third-party) account that must be protected."""
        user = None
        if user_id:
            user = self.get_user_by_id(user_id)
        elif email:
            user = self.get_user_by_email(email)
        if not user:
            return False
        return user.is_superuser() or user.is_admin() or not user.is_third_party()

    def delete_user(self, email, allow_admin=False):
        # Check if the user exists
        norm_email = (email or "").strip().lower()
        for u in self.users:
            if u.get_email().strip().lower() == norm_email:
                if not allow_admin and self.is_protected_user(email=norm_email) is True:
                    LOGGER.warning(
                        "Refusing to delete protected user '%s' (ID: %s).",
                        u.get_email(),
                        u.get_id(),
                    )
                    return False
                user_id = u.get_id()
                result = utils.get_return(f"/api/users/{user_id}/", method="DELETE")
                if result is True or (isinstance(result, dict) and not result.get("error")):
                    LOGGER.info("User '%s' deleted successfully.", email)
                    self.reload()
                    return True
                else:
                    LOGGER.warning("Failed to delete user '%s': %s", email, result)
                    return False
        LOGGER.warning("User '%s' does not exist.", email)
        return False

    def upsert_user_from_user_dict(self, user_dict):
        first_name = user_dict.get('first_name', '')
        last_name = user_dict.get('last_name', '')
        email = user_dict.get('email', '')
        group = user_dict.get('group', '')
        return self.upsert_user(first_name, last_name, email, group)

    def create_user_if_missing(self, email, first_name="", last_name="", is_third_party=False):
        """Create a user account if one with the specified email does not exist."""
        norm_email = (email or "").strip().lower()
        for u in self.users:
            if u.get_email().strip().lower() == norm_email:
                return u.get_json()

        payload = {
            "email": norm_email,
            "first_name": first_name or "",
            "last_name": last_name or "",
            "is_third_party": is_third_party,
            "is_active": True,
        }
        res = utils.get_return("/api/users/", method="POST", payload=payload)
        if res and (not isinstance(res, dict) or not res.get("error")):
            self.reload()
            return res
        return None

    def ensure_user_is_assignable_actor(
        self,
        user_id: str,
        folder_id: str | None = None,
        prefer_third_party_group: bool = False,
        include_reader_group: bool = True,
    ) -> bool:
        """Ensure a user has an Actor record in CISO Assistant and respondent + reader group access.

        In CISO Assistant, users with ``is_third_party=True`` are not exposed in ``/api/actors/``
        and therefore cannot be assigned to requirement assignments or perimeters. Furthermore,
        the built-in ``Respondent`` role lacks ``view_asset``, so respondents cannot see the asset
        linked to their applied controls unless they also belong to ``<Domain> - Reader``.
        This helper ensures the user belongs to the target domain's respondent group (preferring
        ``<Domain> - Third-party respondent`` when ``prefer_third_party_group=True``) and
        ``<Domain> - Reader`` (when ``include_reader_group=True``), and clears ``is_third_party``
        when needed so an Actor record is created.
        """
        if not user_id:
            return False

        user_data = utils.get_return(f"/api/users/{user_id}/", log_errors=False)
        if not isinstance(user_data, dict) or user_data.get("error"):
            cached_user = self.get_user_by_id(user_id)
            user_data = cached_user.get_json() if cached_user else None
        if not isinstance(user_data, dict):
            return False

        existing_group_ids: list[str] = []
        for g in user_data.get("user_groups") or []:
            gid = g.get("id") if isinstance(g, dict) else (str(g) if g else "")
            if gid and gid not in existing_group_ids:
                existing_group_ids.append(str(gid))

        user_groups = utils.get_all_results("/api/user-groups/", force_reload=False)
        target_group_id = self._find_respondent_group_id(
            folder_id=folder_id,
            prefer_third_party=prefer_third_party_group,
            user_groups=user_groups,
        )
        reader_group_id = (
            self._find_reader_group_id(
                folder_id=folder_id,
                user_groups=user_groups,
            )
            if include_reader_group
            else None
        )

        new_group_ids = list(existing_group_ids)
        for gid in (target_group_id, reader_group_id):
            if gid and gid not in new_group_ids:
                new_group_ids.append(gid)

        patch_payload: dict[str, object] = {}
        if new_group_ids != existing_group_ids:
            patch_payload["user_groups"] = new_group_ids
        if user_data.get("is_third_party") is True:
            patch_payload["is_third_party"] = False

        if not patch_payload:
            return True

        res = utils.get_return(
            f"/api/users/{user_id}/",
            method="PATCH",
            payload=patch_payload,
            log_errors=False,
        )
        if res and (not isinstance(res, dict) or not res.get("error")):
            self.reload()
            return True
        LOGGER.warning(
            "Failed to configure user '%s' as assignable actor (payload=%s): %s",
            user_id,
            patch_payload,
            res,
        )
        return False

    @staticmethod
    def _find_respondent_group_id(
        folder_id: str | None = None,
        prefer_third_party: bool = False,
        user_groups: list | None = None,
    ) -> str | None:
        """Find the best matching respondent UserGroup UUID for a folder (or Global fallback)."""
        if user_groups is None:
            user_groups = utils.get_all_results("/api/user-groups/", force_reload=False)
        if not user_groups:
            return None

        def _folder_of(group: dict) -> str:
            f = group.get("folder")
            if isinstance(f, dict):
                return str(f.get("id") or "")
            return str(f or "")

        def _folder_name_of(group: dict) -> str:
            f = group.get("folder")
            if isinstance(f, dict):
                return str(f.get("str") or "").strip().lower()
            return ""

        def _pick_from(candidates: list[dict]) -> str | None:
            tp_match = None
            resp_match = None
            for g in candidates:
                name = str(g.get("name") or g.get("str") or "").strip().lower()
                gid = g.get("id")
                if not gid:
                    continue
                if "third-party respondent" in name:
                    tp_match = tp_match or str(gid)
                elif name.endswith("- respondent") or name == "respondent":
                    resp_match = resp_match or str(gid)
            if prefer_third_party:
                return tp_match or resp_match
            return resp_match or tp_match

        valid_groups = [g for g in user_groups if isinstance(g, dict)]
        if folder_id:
            folder_groups = [g for g in valid_groups if _folder_of(g) == str(folder_id)]
            picked = _pick_from(folder_groups)
            if picked:
                return picked

        global_groups = [
            g for g in valid_groups
            if _folder_name_of(g) == "global"
            or str(g.get("name") or "").strip().lower().startswith("global -")
        ]
        return _pick_from(global_groups)

    @staticmethod
    def _find_reader_group_id(
        folder_id: str | None = None,
        user_groups: list | None = None,
    ) -> str | None:
        """Find the matching `<Domain> - Reader` UserGroup UUID for a folder (never falls back to Global)."""
        if not folder_id:
            return None
        if user_groups is None:
            user_groups = utils.get_all_results("/api/user-groups/", force_reload=False)
        if not user_groups:
            return None

        for g in user_groups:
            if not isinstance(g, dict):
                continue
            f = g.get("folder")
            fid = str(f.get("id") or "") if isinstance(f, dict) else str(f or "")
            if fid != str(folder_id):
                continue
            name = str(g.get("name") or g.get("str") or "").strip().lower()
            gid = g.get("id")
            if gid and (name.endswith("- reader") or name == "reader"):
                return str(gid)
        return None

    def delete_user_by_id(self, user_id, allow_admin=False):
        """Delete user account by ID.
        
        Refuses to delete protected users (administrators, superusers, internal users) unless allow_admin is True.
        """
        if not allow_admin and self.is_protected_user(user_id=user_id) is True:
            user = self.get_user_by_id(user_id)
            user_label = user.get_email() if user else user_id
            LOGGER.warning(
                "Refusing to delete protected user '%s' (ID: %s).",
                user_label,
                user_id,
            )
            return False

        res = utils.get_return(f"/api/users/{user_id}/", method="DELETE")
        if res is True or (isinstance(res, dict) and not res.get("error")):
            self.reload()
            return True
        return False


class Team:
    def __init__(self, json_user_group):
        self.json_object = json_user_group
    def get_name(self):
        return self.json_object.get('name', '')
    def get_id(self):
        return self.json_object.get('id', '')
    def get_member_names(self):
        return [member.get('str', '') for member in self.json_object.get('members', [])]
    def get_member_ids(self):
        return [member.get('id', '') for member in self.json_object.get('members', [])]
    def add_user(self, user_id):
        current_users = self.get_member_ids()  # Refresh the member list
        print(f"Current members of team '{self.get_name()}': {current_users}")
        # check if the user is already a member of the team
        if user_id in current_users:
            print(f"User with ID '{user_id}' is already a member of team '{self.get_name()}'.")
            return False
        else:
            current_users.append(user_id)  # Add the new user to the list
            payload = {'members': current_users}    
            result = utils.get_return(f"/api/teams/{self.get_id()}/", method="PATCH", payload=payload)
            print(f"Result: {result}")
            if result and (not isinstance(result, dict) or not result.get("error")):
                print(f"User with ID '{user_id}' added to team '{self.get_name()}' successfully.")
                return True
            else:
                print(f"Failed to add user with ID '{user_id}' to team '{self.get_name()}': {result}")
                return False        
    def remove_user(self, user_id):
        current_users = self.get_member_ids()  # Refresh the member list
        print(f"Current members of team '{self.get_name()}': {current_users}")
        # check if the user is a member of the team
        if user_id in current_users:
            current_users.remove(user_id)  # Remove the user from the list
            payload = {'members': current_users}    
            result = utils.get_return(f"/api/teams/{self.get_id()}/", method="PATCH", payload=payload)
            print(f"Result: {result}")
            if result and (not isinstance(result, dict) or not result.get("error")):
                print(f"User with ID '{user_id}' removed from team '{self.get_name()}' successfully.")
                return True
            else:
                print(f"Failed to remove user with ID '{user_id}' from team '{self.get_name()}': {result}")
                return False        
        else:
            print(f"User with ID '{user_id}' is not a member of team '{self.get_name()}'.")
            return False


class TeamDict:
    def __init__(self):
        self.reload()

    def reload(self):
        self.teams = [Team(t) for t in utils.get_all_results("/api/teams/", force_reload=True)]

    def get_teams(self):
        return self.teams
    def print_teams(self):
        print("Teams:")
        for t in self.teams:
            print(f"Name: {t.get_name()}")
            print(f"ID: {t.get_id()}")
            print(f"MEMBER NAMES: {t.get_member_names()}")
            print(f"MEMBER IDs: {t.get_member_ids()}")
    def get_id_from_name(self, name):
        for t in self.teams:
            if t.get_name() == name:
                return t.get_id()
        return None
    def get_name_from_id(self, id):
        for t in self.teams:
            if t.get_id() == id:
                return t.get_name()
        return None
    def upsert_team(self, name):
        # Check if the team already exists
        for t in self.teams:
            if t.get_name() == name:
                print(f"Team '{name}' already exists.")
                return t
        # If the team does not exist, create it
        payload = {'name': name}
        result = utils.get_return("/api/teams/", method="POST", payload=payload)
        print(f"Result: {result}")
        if result and (not isinstance(result, dict) or not result.get("error")):
            print(f"Team '{name}' created successfully.")
            self.reload()
            return result
        else:
            print(f"Failed to create team '{name}': {result}")
            return None
    def add_user_to_team(self, team_name, user_email):
        team_id = self.get_id_from_name(team_name)
        if team_id is None:
            print(f"Team '{team_name}' does not exist.")
            return False
        user_dict = UserDict()
        user_id = user_dict.get_id_from_email(user_email)
        if user_id is None:
            print(f"User '{user_email}' does not exist.")
            return False
        team = Team(utils.get_return(f"/api/teams/{team_id}"))
        return team.add_user(user_id)
    def remove_user_from_team(self, team_name, user_email):
        team_id = self.get_id_from_name(team_name)
        if team_id is None:
            print(f"Team '{team_name}' does not exist.")
            return False
        user_dict = UserDict()
        user_id = user_dict.get_id_from_email(user_email)
        if user_id is None:
            print(f"User '{user_email}' does not exist.")
            return False
        team = Team(utils.get_return(f"/api/teams/{team_id}"))
        return team.remove_user(user_id)   

class Actor:
    def __init__(self, json_actor):
        self.json_object = json_actor
    def get_name(self):
        return self.json_object.get('str', '')
    def get_id(self):
        return self.json_object.get('id', '')

class ActorDict:
    def __init__(self):
        self.reload()

    def reload(self):
        self.actors = [Actor(a) for a in utils.get_all_results("/api/actors/", force_reload=True)]

    def get_actors(self):
        return self.actors
    def print_actors(self):
        print("Actors:")
        for a in self.actors:
            print(f"Name: {a.get_name()}")
            print(f"ID: {a.get_id()}")
    def get_id_from_name(self, name):
        print(f"Searching for actor with name '{name}'")
        for a in self.actors:
            if a.get_name() == name:
                return a.get_id()
        return None
    def get_name_from_id(self, id):
        for a in self.actors:
            if a.get_id() == id:
                return a.get_name()
        return None