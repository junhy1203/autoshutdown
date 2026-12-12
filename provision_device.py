"""Run on an administrator workstation with Application Default Credentials."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re

import requests


def provision(pc_id, destination):
    if not re.fullmatch(r'[A-Za-z0-9_-]{1,128}', pc_id) or pc_id == '__ALL__':
        raise ValueError('Invalid PC ID')
    output = destination.resolve() / 'device.json'
    if output.is_relative_to(Path(__file__).resolve().parent) or output.exists():
        raise ValueError('Choose a private directory outside the repository with no device.json')
    api_key = os.environ['SMARTPOWER_FIREBASE_API_KEY']
    import firebase_admin
    from firebase_admin import auth

    firebase_admin.initialize_app(options={'projectId': 'atss-a1f9e'})
    uid = 'pc-' + hashlib.sha256(pc_id.encode('ascii')).hexdigest()
    # Never grant a claim to a pre-existing account.
    auth.create_user(uid=uid)
    auth.set_custom_user_claims(uid, {'pc_id': pc_id})
    custom_token = auth.create_custom_token(uid).decode('ascii')
    response = requests.post(
        'https://identitytoolkit.googleapis.com/v1/accounts:signInWithCustomToken',
        params={'key': api_key}, json={'token': custom_token, 'returnSecureToken': True},
        timeout=15, allow_redirects=False)
    if response.status_code != 200:
        raise RuntimeError(f'Firebase sign-in failed ({response.status_code}) for {uid}')
    result = response.json()
    claims = auth.verify_id_token(result['idToken'])
    if claims['uid'] != uid or claims.get('pc_id') != pc_id:
        raise RuntimeError('Unexpected device identity')
    with output.open('x', encoding='utf-8') as stream:
        json.dump({'api_key': api_key, 'refresh_token': result['refreshToken']}, stream)
    print(f'{pc_id} ({uid}) registered. Protect {output} as a password.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('pc_id')
    parser.add_argument('private_directory', type=Path)
    args = parser.parse_args()
    provision(args.pc_id, args.private_directory)
