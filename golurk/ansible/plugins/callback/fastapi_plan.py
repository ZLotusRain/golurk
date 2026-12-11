"""Controller-only plan output. It never includes task arguments or secrets."""

import json

from ansible.plugins.callback import CallbackBase


class CallbackModule(CallbackBase):
    CALLBACK_VERSION = 2.0
    CALLBACK_TYPE = "stdout"
    CALLBACK_NAME = "fastapi_plan"

    def __init__(self):
        super().__init__()
        self.plan = None
        self.failed = False

    def v2_runner_on_ok(self, result):
        if result._task.get_name() != "Show deployment targets":
            return
        value = result._result.get("msg", {})
        services = value["service_host_names"]
        self.plan = {
            "roles": {
                "controller": ["localhost"],
                "service": services,
                "nginx": value["nginx_host_names"],
            },
            "groups": {"fastapi_deployment_targets": services},
            "host_vars": {
                name: {
                    "deploy_project_names": value["project"],
                    "fastapi_app_names": value["app"],
                }
                for name in services
            },
        }

    def v2_runner_on_failed(self, result, ignore_errors=False):
        self.failed = True

    def v2_runner_on_unreachable(self, result):
        self.failed = True

    def v2_playbook_on_stats(self, stats):
        if not self.failed and self.plan is not None:
            self._display.display(json.dumps(self.plan))
