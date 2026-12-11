"""Host ownership and recovery must use one namespace and retain failed receipts."""
import contextlib
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'golurk/ansible/scripts'))
from golurk_flow import legacy_guard, resources


class StateAuthorityTests(unittest.TestCase):
    def test_recovery_uses_current_gate_without_undefined_legacy_namespace(self):
        @contextlib.contextmanager
        def gate(root, **kwargs):
            yield {'status': 'unknown'}
        with patch.object(resources, 'host_gate', gate):
            with legacy_guard._preparation_gate(resources, Path('/unused')) as value:
                self.assertEqual(value['status'], 'unknown')

    def test_alternate_namespace_cannot_hide_retained_facts(self):
        with tempfile.TemporaryDirectory() as directory:
            parent = Path(directory).resolve()
            current = parent / 'flow';current.mkdir()
            evidence = current / 'host-reservation.json'
            evidence.write_bytes(b'retained unknown receipt bytes')
            with patch.object(resources, 'AUTHORITY_DIR', parent), patch.dict(os.environ, {}, clear=True):
                with self.assertRaisesRegex(resources.ResourceRefusal, 'another_host_state_namespace_exists'):
                    with resources.host_gate(parent / 'alternate'):
                        self.fail('must refuse')
            self.assertEqual(evidence.read_bytes(), b'retained unknown receipt bytes')
            self.assertFalse((parent / 'alternate').exists())

    def test_configured_root_mismatch_rejected(self):
        with patch.dict(os.environ, {'GOLURK_STATE_ROOT': '/var/lib/golurk/selected'}):
            with self.assertRaisesRegex(resources.ResourceRefusal, 'host_state_root_mismatch'):
                resources.read_reservation('/var/lib/golurk/flow')

    def test_unknown_reservation_is_retained_and_never_stolen(self):
        import json
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, {}, clear=True):
            root = Path(directory).resolve()
            path = root / 'host-reservation.json'
            original = json.dumps({'api_version': 'golurk/host-reservation/v1alpha1',
                                   'status': 'unknown', 'flow_run_id': 'original-run',
                                   'receipt_ref': '/retained/original.json'}).encode()
            path.write_bytes(original)
            with self.assertRaisesRegex(resources.ResourceRefusal, 'host_reserved_by_unresolved_deployment'):
                with resources.host_gate(root):
                    self.fail('must refuse')
            with resources.host_gate(root, manage_reservation=True) as reservation:
                self.assertEqual(reservation['status'], 'unknown')
            self.assertEqual(path.read_bytes(), original)
