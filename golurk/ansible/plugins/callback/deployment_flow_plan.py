"""Only emit the verified deployment artifact; never raw inventory diagnostics."""
import json
from ansible.plugins.callback import CallbackBase


class CallbackModule(CallbackBase):
    CALLBACK_VERSION = 2.0
    CALLBACK_TYPE = 'stdout'
    CALLBACK_NAME = 'deployment_flow_plan'

    def __init__(self):
        super().__init__()
        self.plan = None
        self.failed = False

    def v2_runner_on_ok(self, result):
        if result._task.get_name() == 'Show unified deployment plan':
            self.plan = result._result.get('msg')

    def v2_runner_on_failed(self, result, ignore_errors=False):
        self.failed = True
        self._display.warning('Unified deployment plan rejected; inspect local inputs without exposing secrets.')

    def v2_runner_on_unreachable(self, result):
        self.failed = True

    def v2_playbook_on_stats(self, stats):
        if not self.failed and self.plan is not None:
            self._display.display(json.dumps(self.plan, sort_keys=True))
