import asyncio
import json
import time
import unittest
from unittest.mock import AsyncMock, Mock, patch

import custom_server as relay
from device_auth import DeviceAuth


class DeviceTests(unittest.TestCase):
    @patch('device_auth.requests.post')
    @patch('device_auth.Path.read_text', return_value='{"api_key":"key","refresh_token":"test"}')
    def test_token_reused_and_renewed_before_expiry(self, read, post):
        auth = DeviceAuth()
        post.return_value.json.return_value = {'id_token': 'first', 'expires_in': '3600'}
        for _ in range(10000):
            self.assertEqual(auth.token(), 'first')
        read.assert_called_once()
        post.assert_called_once()
        post.return_value.json.return_value = {'id_token': 'second', 'expires_in': '3600'}
        auth._renew_at = auth._retry_at = 0
        with patch('device_auth.threading.Thread') as thread:
            self.assertEqual(auth.token(), 'first')
            self.assertEqual(auth.token(), 'first')
            thread.assert_called_once()
            thread.call_args.kwargs['target']()
        self.assertEqual(auth.token(), 'second')
        self.assertEqual(post.call_count, 2)

    @patch('device_auth.Path.read_text', side_effect=FileNotFoundError)
    def test_no_anonymous_fallback(self, read):
        auth = DeviceAuth()
        for _ in range(10):
            with self.assertRaises(OSError):
                auth.token()
        read.assert_called_once()


class RelayTests(unittest.IsolatedAsyncioTestCase):
    def socket(self, pc='PC_01'):
        ws = AsyncMock()
        ws.remote_address = ('localhost', 0)
        ws.recv.return_value = json.dumps(dict(type='auth', role='client', pc_id=pc, token='test'))
        return ws

    async def test_identity_limits_and_cleanup(self):
        device = {'pc_id': 'PC_01', 'sub': 'device', 'exp': time.time() + 120}
        with (patch.object(relay, '_verify_firebase_token', return_value=(device, None)),
              patch.object(relay, 'log'), patch.object(relay, '_broadcast_to_admins') as broadcast):
            other = self.socket('PC_02')
            await relay.handler(other)
            self.assertEqual(json.loads(other.send.call_args.args[0])['status'], 'fail')
            ws = self.socket()
            duplicate = self.socket()

            async def messages():
                await relay.handler(duplicate)
                self.assertEqual(json.loads(duplicate.send.call_args.args[0])['status'], 'fail')
                self.assertIs(relay._owners['PC_01'], ws)
                yield json.dumps({'type': 'status', 'payload': {'status': 'online'}})
                self.assertIn('PC_01', relay._pcs)
                yield ' ' * (relay.MAX_STATUS_BYTES + 1)

            ws.__aiter__ = Mock(return_value=messages())
            await relay.handler(ws)
            ws.close.assert_awaited_once_with(code=1009, reason='Status too large')
            self.assertEqual(broadcast.await_count, 2)
            self.assertFalse(relay._owners or relay._pcs or relay._client_connections)

    async def test_expired_connection_cannot_receive_commands(self):
        ws = self.socket()
        info = {'exp': time.time() - 1}
        with (patch.dict(relay._owners, {'PC_01': ws}),
              patch.dict(relay._client_connections, {ws: info})):
            await relay._send_to_client('PC_01', {'type': 'command'})
            ws.send.assert_not_awaited()
            await asyncio.wait_for(relay._expire_session(ws, info), timeout=1)
            ws.close.assert_awaited_once()
