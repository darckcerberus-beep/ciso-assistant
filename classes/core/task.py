
from .. import utils


class Task:
    """Simple wrapper around a task payload returned by the API."""

    def __init__(self, json_task):
        self.json_object = json_task

    def get_json(self):
        return self.json_object

    def get_name(self):
        return self.json_object.get("name", "")

    def get_id(self):
        return self.json_object.get("id", "")


class TaskDict:
    """Collection of task nodes loaded from the API."""

    def __init__(self):
        self.reload()

    def reload(self):
        # Fetch all task nodes and wrap each payload in a Task object.
        self.tasks = [Task(task) for task in utils.get_all_results("/api/task-nodes/", force_reload=True)]

    def get_tasks(self):
        return self.tasks

    def print_tasks(self):
        for task in self.tasks:
            utils.log(f"Name: {task.get_name()}")
            utils.log(f"ID: {task.get_id()}")


class TaskTemplate:
    """Simple wrapper around a task template payload returned by the API."""

    def __init__(self, json_task_template):
        self.json_object = json_task_template

    def get_json(self):
        return self.json_object

    def get_name(self):
        return self.json_object.get("name", "")

    def get_id(self):
        return self.json_object.get("id", "")

    def get_is_reccurring(self):
        # Keep the original key name to preserve compatibility with existing callers.
        return self.json_object.get("is_recurrent", False)


class TaskTemplateDict:
    """Collection of task templates loaded from the API."""

    def __init__(self):
        self.reload()

    def reload(self):
        # Fetch all task templates and wrap each payload in a TaskTemplate object.
        self.task_templates = [TaskTemplate(template) for template in utils.get_all_results("/api/task-templates/", force_reload=True)]

    def get_task_templates(self):
        return self.task_templates

    def print_task_templates(self):
        utils.log("Task Templates:")
        for template in self.task_templates:
            utils.log(f"Name: {template.get_name()}")
            utils.log(f"ID: {template.get_id()}")
            utils.log(f"Is Recurrent: {template.get_is_reccurring()}")

    def delete_templates_for_applied_control(self, applied_control_id):
        """Delete or unlink task templates associated with a specific applied control ID."""
        if not applied_control_id:
            return 0
        target_id = str(applied_control_id)
        deleted_count = 0
        modified = False
        templates_iter = (
            list(self.task_templates.values())
            if isinstance(self.task_templates, dict)
            else list(self.task_templates)
        )
        for template in templates_iter:
            tid = template.get_id()
            if not tid:
                continue
            applied_controls = template.json_object.get("applied_controls") or []
            if not isinstance(applied_controls, list):
                continue
            ctrl_ids = []
            for c in applied_controls:
                cid = c.get("id") if isinstance(c, dict) else c
                if cid:
                    ctrl_ids.append(str(cid))
            if target_id not in ctrl_ids:
                continue
            remaining = [cid for cid in ctrl_ids if cid != target_id]
            if remaining:
                # Shared template: unlink only this control instead of deleting for other controls
                res = utils.get_return(
                    f"/api/task-templates/{tid}/",
                    method="PATCH",
                    payload={"applied_controls": remaining},
                )
                if isinstance(res, dict) and not res.get("error"):
                    modified = True
            else:
                res = utils.get_return(f"/api/task-templates/{tid}/", method="DELETE")
                if res is True or (isinstance(res, dict) and not res.get("error")):
                    deleted_count += 1
                    modified = True
        if modified:
            self.reload()
        return deleted_count