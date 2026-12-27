"""Entity models and third-party representative management.

Entities represent legal entities, internal root organizations, or external third parties/vendors:
- Builtin entity (builtin=True): Internal parent organization.
- External entity (builtin=False): Third-party vendor, partner, or supplier subjected to external audits.
- Entity representatives: Users assigned as liaisons or audit points of contact for an entity.
"""

import logging

from .. import utils


def _extract_ref_id(value):
    if isinstance(value, dict):
        return str(value.get('id', ''))
    return str(value) if value else ''


def _group_name_matches_entity(group_name: str, entity_name: str) -> bool:
    """Match an entity-specific CISO Assistant user group name without substring collisions.

    Matches e.g. 'Acme', 'Acme - Third-party respondent', 'Acme/Entity assessment of Acme - ...',
    or 'Entity assessment of Acme - ...', while preventing short entity names like 'IT' from
    matching 'Global - Auditor' ('audITor') or 'Entity assessment - Other' ('entITy').
    """
    g = (group_name or '').strip().lower()
    e = (entity_name or '').strip().lower()
    if not g or not e:
        return False
    if g == e:
        return True
    # Check exact prefix/path segments separated by '/', ' - ', or ' of '
    segments = [seg.strip() for seg in g.split('/') if seg.strip()]
    for seg in segments:
        if seg == e:
            return True
        if seg.startswith(f"{e} - ") or seg.endswith(f" - {e}"):
            return True
        if seg.startswith(f"entity assessment of {e}"):
            rest = seg[len(f"entity assessment of {e}"):]
            if not rest or rest.startswith(" -") or rest.startswith(" "):
                if not rest or rest.startswith(" -"):
                    return True
    return False


def get_external_entity_representative_emails() -> dict[str, list[str]]:
    """Return configured representative email addresses by external entity name."""
    return {}


class Entity:
    """Represents an organizational or external entity."""

    def __init__(self, json_entity):
        self.json_object = json_entity

    def get_json(self):
        return self.json_object

    def get_name(self):
        return self.json_object.get('name', '')

    def get_id(self):
        return self.json_object.get('id', '')

    def is_builtin(self):
        return bool(self.json_object.get('builtin', False))

    def is_external(self):
        """Return True when the entity should be treated as external/third-party.

        The platform marks the internal root entity as builtin. External entities
        are non-builtin records.
        """
        return not self.is_builtin()

    def get_folder_id(self):
        """Return the folder ID associated with this entity."""
        folder = self.json_object.get('folder', {})
        if isinstance(folder, dict):
            return folder.get('id', '')
        return str(folder) if folder else ''

    def get_representatives(self):
        """Return the list of representatives attached to this entity.

        Resolution order:
        1. Dedicated representatives endpoint (/api/representatives/)
        2. Entity payload legacy fields for backward compatibility
        """
        entity_id = self.get_id()
        if entity_id:
            representatives = utils.get_all_results('/api/representatives/', params={'entity': entity_id}, force_reload=True)
            if representatives:
                return representatives

        representatives = self.json_object.get('representatives') or []
        if representatives:
            return representatives
        return self.json_object.get('entity_representatives') or []

    def get_representative_ids(self):
        """Return canonical representative user IDs attached to the entity.

        Resolution order:
        1. Direct entity representative payloads (``user.id``/``user_id``)
        2. Settings-mapped representative emails for this entity
        3. Users whose group names specifically reference this entity
        """
        representative_ids = []

        entity_name = (self.get_name() or '').strip().lower()

        for representative in self.get_representatives() or []:
            if isinstance(representative, dict):
                has_user_key = 'user' in representative
                user = representative.get('user')
                if isinstance(user, dict) and user.get('id'):
                    representative_ids.append(str(user.get('id')))
                    continue
                if user:
                    representative_ids.append(str(user))
                    continue
                if representative.get('user_id'):
                    representative_ids.append(str(representative.get('user_id')))
                    continue
                # If 'user' key was explicitly present and None/empty, do NOT treat representative PK as user ID
                if not has_user_key and representative.get('id'):
                    representative_ids.append(str(representative.get('id')))
                    continue
                utils.log(
                    f"Representative payload missing canonical user ID (user.id/user_id) for entity {self.get_id()}; skipping: {representative}",
                    level=logging.WARNING,
                )
            elif representative:
                representative_ids.append(str(representative))

        users = utils.get_all_results('/api/users/', force_reload=True)

        users_by_email = {
            str(user.get('email')).lower(): str(user.get('id'))
            for user in users
            if isinstance(user, dict) and user.get('email') and user.get('id')
        }

        configured_representative_emails = get_external_entity_representative_emails().get(entity_name, [])
        for email in configured_representative_emails:
            user_id = users_by_email.get(str(email).lower())
            if user_id:
                representative_ids.append(user_id)

        if entity_name:
            for user in users:
                if not isinstance(user, dict) or not user.get('id'):
                    continue
                user_id = str(user.get('id'))
                for group in user.get('user_groups', []) or []:
                    group_name = group.get('str', '') if isinstance(group, dict) else str(group)
                    if _group_name_matches_entity(group_name, entity_name):
                        representative_ids.append(user_id)
                        break

        return list(dict.fromkeys(representative_ids))

    def get_representative_id(self):
        """Return the first canonical representative user ID for the entity."""
        representative_ids = self.get_representative_ids()
        return representative_ids[0] if representative_ids else None
    def print_json(self):
        utils.log(str(self.json_object))

    def print_name(self):
        utils.log(f"Name: {self.get_name()}")

    def print_id(self):
        utils.log(f"ID: {self.get_id()}")


class EntityRepresentative:
    """Represent a user linked to an entity as a third-party representative."""

    def __init__(self, json_entity_representative):
        self.json_object = json_entity_representative

    def get_json(self):
        return self.json_object

    def get_id(self):
        return self.json_object.get('id', '')

    def get_entity_id(self):
        entity = self.json_object.get('entity', {})
        if isinstance(entity, dict):
            return entity.get('id', '') or ''
        return str(entity) if entity else ''

    def get_user_id(self):
        user = self.json_object.get('user', {})
        if isinstance(user, dict):
            return user.get('id', '')
        return str(user) if user else self.json_object.get('user_id', '')

    def get_role(self):
        return self.json_object.get('role', '')

    def get_name(self):
        user = self.json_object.get('user', {})
        if isinstance(user, dict):
            full_name = ' '.join(filter(None, [user.get('first_name', ''), user.get('last_name', '')])).strip()
            if full_name:
                return full_name
            return user.get('email', '')
        return self.json_object.get('name', '')


class EntityRepresentativeDict:
    """Manage the links between entities and their representatives."""

    def __init__(self):
        self.reload()

    def reload(self):
        self.entity_representatives = []
        # Primary source: dedicated representatives endpoint.
        for representative in utils.get_all_results('/api/representatives/', force_reload=True):
            if not isinstance(representative, dict):
                continue

            entity_id = _extract_ref_id(representative.get('entity'))
            user_id = _extract_ref_id(representative.get('user'))
            if not entity_id or not user_id:
                continue

            self.entity_representatives.append(
                EntityRepresentative({
                    'id': representative.get('id') or user_id,
                    'entity': {'id': entity_id},
                    'user': {'id': user_id},
                    'role': representative.get('role', 'representative'),
                })
            )

        # Backward-compatibility source: some responses still carry
        # representatives on entity-assessment records.
        for assessment in utils.get_all_results("/api/entity-assessments/", force_reload=True):
            entity = assessment.get('entity', {})
            entity_id = _extract_ref_id(entity)
            if not entity_id:
                continue

            representatives = assessment.get('representatives', []) or assessment.get('entity_representatives', [])
            if not isinstance(representatives, list):
                continue

            for representative in representatives:
                if not isinstance(representative, dict):
                    continue

                user = representative.get('user', {})
                representative_id = ''
                if isinstance(user, dict) and user.get('id'):
                    representative_id = user.get('id')
                elif representative.get('user_id'):
                    representative_id = representative.get('user_id')
                elif representative.get('id'):
                    representative_id = representative.get('id')
                if not representative_id:
                    utils.log(
                        f"Representative payload missing canonical user ID (user.id/user_id/id) for entity {entity_id}; skipping: {representative}",
                        level=logging.WARNING,
                    )
                    continue

                if any(
                    existing.get_entity_id() == str(entity_id)
                    and existing.get_user_id() == str(representative_id)
                    for existing in self.entity_representatives
                ):
                    continue

                rep_record_id = representative.get('id')
                self.entity_representatives.append(
                    EntityRepresentative({
                        'id': rep_record_id or representative_id,
                        'entity': {'id': entity_id},
                        'user': {'id': representative_id},
                        'role': representative.get('role', 'representative'),
                        'synthetic': True,
                    })
                )

        # Some APIs expose the user-to-entity link via the user's group names rather
        # than a dedicated entity-representatives endpoint. Match third-party users to
        # entities by their entity-specific user groups, e.g.:
        # "Mondial Relay/Entity assessment of Mondial Relay - Third-party respondent".
        entity_records = utils.get_all_results('/api/entities/', force_reload=True)
        entity_names = {}
        for entity in entity_records:
            if not isinstance(entity, dict):
                continue
            entity_id = entity.get('id')
            entity_name = entity.get('name')
            if entity_id and entity_name:
                entity_names[entity_name.lower()] = entity_id

        users = utils.get_all_results('/api/users/', force_reload=True)
        users_by_email = {
            str(user.get('email')).lower(): user.get('id')
            for user in users
            if isinstance(user, dict) and user.get('email') and user.get('id')
        }
        configured_representatives = get_external_entity_representative_emails()
        for entity_name, entity_id in entity_names.items():
            for email in configured_representatives.get(entity_name, []):
                user_id = users_by_email.get(email.lower())
                if not user_id or any(
                    representative.get_entity_id() == entity_id
                    and representative.get_user_id() == user_id
                    for representative in self.entity_representatives
                ):
                    continue
                self.entity_representatives.append(
                    EntityRepresentative({
                        'id': user_id,
                        'entity': {'id': entity_id},
                        'user': {'id': user_id},
                        'role': 'representative',
                        'synthetic': True,
                    })
                )

        for user in users:
            if not isinstance(user, dict):
                continue
            user_id = user.get('id')
            if not user_id:
                continue

            seen = False
            for representative in self.entity_representatives:
                if representative.get_user_id() == user_id:
                    seen = True
                    break
            if seen:
                continue

            for group in user.get('user_groups', []) or []:
                group_name = group.get('str', '') if isinstance(group, dict) else str(group)
                if not group_name:
                    continue
                for entity_name, entity_id in entity_names.items():
                    if _group_name_matches_entity(group_name, entity_name):
                        self.entity_representatives.append(
                            EntityRepresentative({
                                'id': user_id,
                                'entity': {'id': entity_id},
                                'user': {'id': user_id},
                                'role': 'representative',
                                'synthetic': True,
                            })
                        )
                        seen = True
                        break
                if seen:
                    break

    def get_entity_representatives(self):
        return self.entity_representatives

    def get_representatives_for_entity(self, entity_id):
        return [
            representative for representative in self.entity_representatives
            if representative.get_entity_id() == entity_id
        ]

    def get_user_ids_for_entity(self, entity_id):
        return [
            representative.get_user_id()
            for representative in self.get_representatives_for_entity(entity_id)
            if representative.get_user_id()
        ]

    def get_entity_ids_for_user(self, user_id):
        return [
            representative.get_entity_id()
            for representative in self.entity_representatives
            if representative.get_user_id() == user_id
        ]

    def upsert_entity_representative(self, entity_id, user_id, role='representative'):
        """Create the link between an entity and a user when it is missing."""
        for representative in self.entity_representatives:
            if isinstance(getattr(representative, "json_object", None), dict) and representative.json_object.get("synthetic"):
                continue
            if representative.get_entity_id() == entity_id and representative.get_user_id() == user_id:
                return representative

        user = utils.get_return(f'/api/users/{user_id}/')
        user_email = user.get('email') if isinstance(user, dict) else None
        if not user_email:
            utils.log(
                f"Cannot create representative link for entity {entity_id} and user {user_id}: missing user email",
                level=logging.ERROR,
            )
            return None

        # Check if representative already exists with this email or user_id
        all_representatives = utils.get_all_results('/api/representatives/', force_reload=True)
        norm_email = user_email.strip().lower()
        existing_rep = None
        for rep in all_representatives:
            if not isinstance(rep, dict):
                continue
            rep_email = str(rep.get('email') or '').strip().lower()
            rep_user = rep.get('user', {})
            rep_user_id = rep_user.get('id') if isinstance(rep_user, dict) else rep_user
            if (rep_email and rep_email == norm_email) or (rep_user_id and str(rep_user_id) == str(user_id)):
                existing_rep = rep
                break

        if existing_rep:
            rep_id = existing_rep.get('id')
            utils.log(
                f"Representative with email '{user_email}' already exists (ID: {rep_id}); linking to entity {entity_id}",
                level=logging.INFO,
            )
            patch_payload = {'entity': entity_id}
            if role:
                patch_payload['role'] = role
            if user_id and not existing_rep.get('user'):
                patch_payload['user'] = user_id
            patch_res = utils.get_return(f'/api/representatives/{rep_id}/', method='PATCH', payload=patch_payload, log_errors=False)
            self.reload()
            if patch_res and (not isinstance(patch_res, dict) or not patch_res.get('error')):
                return patch_res
            utils.log(f"Failed to link existing representative {rep_id} to entity {entity_id}: {patch_res}", level=logging.ERROR)
            return None

        payload = {
            'entity': entity_id,
            'user': user_id,
            'email': user_email,
            'first_name': user.get('first_name', '') if isinstance(user, dict) else '',
            'last_name': user.get('last_name', '') if isinstance(user, dict) else '',
            'role': role,
        }
        result = utils.get_return('/api/representatives/', method='POST', payload=payload, log_errors=False)
        if result and (not isinstance(result, dict) or not result.get('error')):
            self.reload()
            return result

        if isinstance(result, dict) and "already exists" in str(result.get('details', '')):
            all_reps = utils.get_all_results('/api/representatives/', force_reload=True)
            for rep in all_reps:
                if isinstance(rep, dict) and str(rep.get('email') or '').strip().lower() == norm_email:
                    rep_id = rep.get('id')
                    patch_payload = {'entity': entity_id}
                    if role:
                        patch_payload['role'] = role
                    if user_id and not rep.get('user'):
                        patch_payload['user'] = user_id
                    patch_res = utils.get_return(f'/api/representatives/{rep_id}/', method='PATCH', payload=patch_payload, log_errors=False)
                    self.reload()
                    if patch_res and (not isinstance(patch_res, dict) or not patch_res.get('error')):
                        return patch_res
                    return None

        utils.log(f"Failed to create entity representative for entity {entity_id} and user {user_id}: {result}", level=logging.ERROR)
        return None

    def delete_representatives_for_entity(self, entity_id):
        """Delete all real (non-synthetic) representative links for a given entity."""
        deleted = 0
        for rep in list(self.get_representatives_for_entity(entity_id)):
            if isinstance(getattr(rep, "json_object", None), dict) and rep.json_object.get("synthetic"):
                continue
            rep_id = rep.get_id()
            if rep_id:
                res = utils.get_return(f"/api/representatives/{rep_id}/", method="DELETE")
                if res is True or (isinstance(res, dict) and not res.get("error")):
                    deleted += 1
        if deleted > 0:
            self.reload()
        return deleted


class EntityDict:
    def __init__(self):
        self.reload()

    def reload(self):
        self.entities = [Entity(e) for e in utils.get_all_results("/api/entities/", force_reload=True)]

    def get_entities(self):
        return self.entities

    def get_id_from_name(self, name):
        for entity in self.entities:
            if entity.get_name() == name:
                return entity.get_id()
        return None

    def get_name_from_id(self, entity_id):
        for entity in self.entities:
            if entity.get_id() == entity_id:
                return entity.get_name()
        return None

    def get_external_entities(self):
        return [entity for entity in self.entities if entity.is_external()]

    def create_entity(self, name, folder_id=None, description=None):
        """Create an external entity scoped by folder_id."""
        for entity in self.entities:
            if entity.get_name() == name:
                if folder_id and entity.get_folder_id() and entity.get_folder_id() != str(folder_id):
                    continue
                return entity.get_json()

        payload = {
            "name": name,
            "is_active": True,
        }
        if folder_id:
            payload["folder"] = folder_id
        if description:
            payload["description"] = description

        res = utils.get_return("/api/entities/", method="POST", payload=payload)
        if res and (not isinstance(res, dict) or not res.get("error")):
            self.reload()
            return res
        return None

    def delete_entity(self, entity_id):
        """Delete an external entity by ID."""
        res = utils.get_return(f"/api/entities/{entity_id}/", method="DELETE")
        if res is True or (isinstance(res, dict) and not res.get("error")):
            self.reload()
            return True
        return False
