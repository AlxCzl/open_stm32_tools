import struct
import tempfile
import unittest
from contextlib import redirect_stderr
from io import StringIO
from pathlib import Path
from unittest import mock

from open_stm32_tools.programmer import (
    DFU_DNLOAD,
    DFU_GETSTATE,
    DFU_GETSTATUS,
    USB_SDP_ARGS,
    USB_SDP_PAYLOAD,
    USBDFUConnection,
    sdp_provision_usb,
)


class FakeDFUDevice:
    def __init__(self):
        self.downloads = []
        self.requests = []
        self.state = 2
        self.status_state = 5
        self.status_responses = []

    def ctrl_transfer(self, request_type, request, value, index, data, timeout):
        self.requests.append((request_type, request))
        if request_type == 0x21 and request == DFU_DNLOAD:
            payload = bytes(data)
            self.downloads.append((value, payload))
            return len(payload)
        if request_type == 0xA1 and request == DFU_GETSTATUS:
            if self.status_responses:
                response = self.status_responses.pop(0)
                if isinstance(response, Exception):
                    raise response
                return response
            return bytes([0, 0, 0, 0, self.status_state, 0])
        if request_type == 0xA1 and request == DFU_GETSTATE:
            return bytes([self.state])
        raise AssertionError((request_type, request, value, index, data, timeout))


class USBDFUConnectionTest(unittest.TestCase):
    def setUp(self):
        self.device = FakeDFUDevice()
        self.connection = USBDFUConnection(transfer_size=4)
        self.connection._device = self.device
        self.connection._interface = 0

    def test_write_memory_uses_set_address_and_data_blocks(self):
        self.connection.write_memory(0x20004000, b'abcdefghij')

        self.assertEqual(self.device.downloads, [
            (0, b'\x21' + struct.pack('<I', 0x20004000)),
            (2, b'abcd'),
            (3, b'efgh'),
            (4, b'ij'),
        ])

    def test_one_byte_tail_is_padded(self):
        self.connection.write_memory(0x20004000, b'abcde')

        self.assertEqual(self.device.downloads[-1], (3, b'e\x00'))

    def test_recovery_does_not_trigger_pending_command(self):
        self.connection._recover_idle()

        self.assertEqual(self.device.requests, [
            (0xA1, DFU_GETSTATE),
            (0xA1, DFU_GETSTATE),
        ])

    def test_idle_status_does_not_count_as_download_success(self):
        self.device.status_state = 2

        with self.assertRaisesRegex(RuntimeError, 'Unexpected USB DFU state 2'):
            self.connection.provision(USB_SDP_ARGS)

    def test_provision_completes_then_resets_and_reconnects(self):
        self.device.status_responses = [
            bytes([0, 0, 0, 0, 4, 0]),
            bytes([0, 0, 0, 0, 5, 0]),
            OSError('expected reset disconnect'),
        ]
        events = []
        self.connection.disconnect = lambda: events.append('disconnect')
        self.connection.connect = lambda: events.append('connect')

        self.connection.provision(USB_SDP_ARGS)

        self.assertEqual(self.device.downloads, [
            (0, b'\x83' + struct.pack('<I', USB_SDP_ARGS)),
            (0, b'\x81\x04\x00\x00\x00'),
        ])
        self.assertEqual(events, ['disconnect', 'connect'])

    def test_unsupported_target_requires_confirmation(self):
        stderr = StringIO()
        with mock.patch('sys.stdin.isatty', return_value=False), \
             redirect_stderr(stderr), \
             self.assertRaisesRegex(RuntimeError, 'interactive terminal'):
            self.connection._confirm_unsupported_target(0x123, '@Device ID/0x123')

        self.assertIn('UNSUPPORTED TARGET', stderr.getvalue())

    def test_unsupported_target_override(self):
        self.connection._allow_unsupported_target = True
        stderr = StringIO()

        with redirect_stderr(stderr):
            self.connection._confirm_unsupported_target(0x123, '@Device ID/0x123')

        self.assertIn('--allow-unsupported-target was specified', stderr.getvalue())


class RecordingConnection:
    def __init__(self):
        self.writes = []
        self.provision_address = None

    def _log(self, message):
        pass

    def write_memory(self, address, data):
        self.writes.append((address, data))

    def provision(self, address):
        self.provision_address = address


class USBSDPTest(unittest.TestCase):
    def test_capture_obk_layout(self):
        payload = bytes(range(96))
        obk = struct.pack('<III', 0x0FFD0400, len(payload), 1) + payload

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'capture.obk'
            path.write_bytes(obk)
            connection = RecordingConnection()
            sdp_provision_usb(connection, path)

        self.assertEqual(connection.writes, [
            (USB_SDP_PAYLOAD, payload),
            (USB_SDP_ARGS, bytes.fromhex(
                '184005200004fd0f60000000aaa0f5f5c4d4796b')),
        ])
        self.assertEqual(connection.provision_address, USB_SDP_ARGS)


if __name__ == '__main__':
    unittest.main()
