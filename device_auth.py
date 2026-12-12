"""Per-PC Firebase credentials. Never put these in remotely editable config."""
import json
import os
from pathlib import Path
import threading
import time

import requests


class DeviceAuth:
    def __init__(self):
        self._lock = threading.Lock()
        self._token = None
        self._refresh = None
        self._renew_at = self._expires = self._retry_at = 0

    def token(self):
        now = time.monotonic()
        if now < self._renew_at:
            return self._token
        if now < self._expires:
            # Keep polling and streaming on the still-valid token during renewal.
            if now >= self._retry_at and self._lock.acquire(blocking=False):
                try:
                    if now >= max(self._renew_at, self._retry_at):
                        self._retry_at = now + 15
                        threading.Thread(target=self._renew, daemon=True).start()
                finally:
                    self._lock.release()
            return self._token
        return self._renew()

    def _renew(self):
        with self._lock:
            now = time.monotonic()
            if now < self._renew_at:
                return self._token
            if now < self._retry_at and now >= self._expires:
                raise OSError('PC 인증 재시도 대기 중입니다.')
            self._retry_at = now + 15
            path = Path(os.environ.get('ProgramData', 'C:/ProgramData')) / 'SmartPower' / 'device.json'
            try:
                config = json.loads(path.read_text(encoding='utf-8-sig'))
                key = config['api_key']
                refresh = self._refresh or config['refresh_token']
                if not key or not refresh:
                    raise ValueError
                response = requests.post(
                    'https://securetoken.googleapis.com/v1/token', params={'key': key},
                    data={'grant_type': 'refresh_token', 'refresh_token': refresh},
                    timeout=5, allow_redirects=False)
                response.raise_for_status()
                result = response.json()
                lifetime = int(result['expires_in'])
                token = result['id_token']
                if not isinstance(token, str) or not token or lifetime <= 0:
                    raise ValueError
                self._refresh = result.get('refresh_token') or refresh
                self._token = token
                self._expires = now + lifetime
                self._renew_at = self._expires - min(300, lifetime / 2)
                return token
            except (OSError, ValueError, KeyError, TypeError):
                pass
            if time.monotonic() < self._expires:
                return self._token
            raise OSError('PC 인증 실패. Firebase 장치 등록을 확인하세요.')


device_auth = DeviceAuth()
