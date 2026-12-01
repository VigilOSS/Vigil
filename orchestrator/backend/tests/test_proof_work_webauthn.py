from __future__ import annotations

import base64
import hashlib
import json
import time
from concurrent.futures import ThreadPoolExecutor

import cbor2
import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from app import db
from app.config import settings
from tests.test_proof_work_api import BASE, claim, prepare, seed
from tests.test_proof_work_live_authority import approval, policy

ORIGIN = 'http://localhost:18000'
RP_ID = 'localhost'
CREDENTIAL_ID = b'acme-proof-operator'
PRIVATE_KEY = ec.derive_private_key(1, ec.SECP256R1())


def b64(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode('ascii').rstrip('=')


def public_key() -> str:
    numbers = PRIVATE_KEY.public_key().public_numbers()
    return b64(cbor2.dumps({
        1: 2, 3: -7, -1: 1,
        -2: numbers.x.to_bytes(32, 'big'), -3: numbers.y.to_bytes(32, 'big'),
    }))


@pytest.fixture
def enrolled(monkeypatch):
    def configure(**extra):
        for attr, value in {
            'proof_webauthn_enabled': True,
            'proof_webauthn_credential_id': b64(CREDENTIAL_ID),
            'proof_webauthn_public_key': public_key(),
            'orchestrator_public_url': ORIGIN,
            **extra,
        }.items():
            monkeypatch.setitem(vars(settings), attr, value)
    return configure


def request_challenge(client, work, binding_digest=None):
    return client.post(f'{BASE}/proof-work/{work["id"]}/approval/challenge', json={
        'binding_digest': binding_digest if binding_digest is not None else work['binding_digest'],
    })


def challenge(client, work):
    response = request_challenge(client, work)
    assert response.status_code == 200, response.text
    return response.json()


def signed(challenge, *, origin=ORIGIN, rp_id=RP_ID, credential_id=CREDENTIAL_ID,
           flags=0b101, sign_count=1, cross_origin=False, private_key=PRIVATE_KEY):
    client_data = json.dumps({
        'type': 'webauthn.get', 'challenge': challenge['public_key']['challenge'],
        'origin': origin, 'crossOrigin': cross_origin,
    }).encode()
    authenticator_data = hashlib.sha256(rp_id.encode()).digest() + bytes([flags]) + sign_count.to_bytes(4, 'big')
    signature = private_key.sign(authenticator_data + hashlib.sha256(client_data).digest(), ec.ECDSA(hashes.SHA256()))
    encoded_id = b64(credential_id)
    return {
        'approved': True,
        'actor': 'ui',
        'webauthn': {
            'challenge_id': challenge['challenge_id'],
            'credential': {
                'id': encoded_id, 'rawId': encoded_id, 'type': 'public-key',
                'response': {
                    'clientDataJSON': b64(client_data), 'authenticatorData': b64(authenticator_data),
                    'signature': b64(signature),
                },
            },
        },
    }


def submit(client, work, body):
    return client.post(f'{BASE}/proof-work/{work["id"]}/approval', json=body)


def test_enrolled_live_work_requires_verification_even_under_full_send(client, isolate_settings, enrolled):
    path = seed(client, isolate_settings)
    policy(path, 'full_send')
    enrolled()

    work = prepare(client, 'web')
    assert work.get('approval_authenticator_required') is True
    assert work['approval_required'] is True
    assert claim(client, work).status_code == 409
    assert approval(client, work).status_code == 403
    assert approval(client, work, False).json()['approval_decision'] == 'revoked'

    code = prepare(client, 'code')
    assert code['approval_authenticator_required'] is False
    assert code['approval_required'] is False
    assert request_challenge(client, code).status_code == 409


def test_existing_audit_approval_is_retained_without_granting_enrolled_authority(client, isolate_settings, enrolled):
    seed(client, isolate_settings)
    work = prepare(client, 'web')
    assert approval(client, work).status_code == 200
    enrolled()

    now = client.get(f'{BASE}/proof-work/{work["id"]}').json()
    assert now['approval_required'] is True
    assert now['approval_decision'] is None
    assert json.loads(now['events'][-1]['details_json'])['human_confirmation'] == ' Yes, bounded Acme proof.\n'


def test_confirmed_credential_grants_exact_authority_once(client, isolate_settings, enrolled):
    seed(client, isolate_settings)
    enrolled()
    work = prepare(client, 'web')
    issued = challenge(client, work)
    assert issued['binding_digest'] == work['binding_digest']
    assert issued['public_key']['rpId'] == RP_ID
    assert issued['public_key']['allowCredentials'] == [{'id': b64(CREDENTIAL_ID), 'type': 'public-key'}]
    assert issued['public_key']['userVerification'] == 'required'
    assert challenge(client, work)['challenge_id'] == issued['challenge_id']

    body = signed(issued)
    with ThreadPoolExecutor(max_workers=2) as pool:
        responses = list(pool.map(lambda _: submit(client, work, body), range(2)))
    assert sorted(response.status_code for response in responses) == [200, 409]
    approved = next(response for response in responses if response.status_code == 200)
    assert approved.json()['approval_required'] is False
    assert approved.json()['approval_authenticator_verified'] is True
    record = json.loads(approved.json()['events'][-1]['details_json'])
    assert record['webauthn']['user_verified'] is True
    assert record['webauthn']['sign_count'] == 1
    assert record['human_confirmation'] is None
    assert submit(client, work, body).status_code == 409
    assert claim(client, work).status_code == 200
    assert approval(client, work, False).status_code == 200
    denied = client.patch(f'{BASE}/proof-work/{work["id"]}', json={
        'agent_id': 'PROOF-1', 'status': 'finished',
    })
    assert denied.status_code == 409


@pytest.mark.parametrize('invalid', [
    {'origin': 'https://example.com'}, {'rp_id': 'example.com'}, {'flags': 1},
    {'credential_id': b'acme-unenrolled'}, {'cross_origin': True},
    {'private_key': ec.derive_private_key(2, ec.SECP256R1())},
], ids=['origin', 'rp', 'verified-user', 'credential-id', 'iframe', 'signature'])
def test_invalid_assertion_leaves_web_approval_required(client, isolate_settings, enrolled, invalid):
    seed(client, isolate_settings)
    enrolled()
    work = prepare(client, 'web')
    response = submit(client, work, signed(challenge(client, work), **invalid))
    assert response.status_code == 403, response.text
    assert client.get(f'{BASE}/proof-work/{work["id"]}').json()['approval_required'] is True


def test_confirmation_rejects_expired_rebound_and_revoked_challenges(client, isolate_settings, enrolled):
    seed(client, isolate_settings)
    enrolled()
    work = prepare(client, 'web')
    assert request_challenge(client, work, '0' * 64).status_code == 409

    first = challenge(client, work)
    with db.get_connection() as connection:
        connection.execute('UPDATE assessment_proof_approval_challenges SET expires_at=? WHERE work_id=?',
                           (int(time.time()) - 1, work['id']))
    assert submit(client, work, signed(first)).status_code == 409

    second = challenge(client, work)
    assert second['challenge_id'] != first['challenge_id']
    assert approval(client, work, False).status_code == 200
    assert submit(client, work, signed(second)).status_code == 409

    third = challenge(client, work)
    assert third['challenge_id'] != second['challenge_id']
    assert submit(client, work, signed(third)).status_code == 200


def test_challenge_cannot_be_used_on_a_revised_preparation(client, isolate_settings, enrolled):
    seed(client, isolate_settings)
    enrolled()
    work = prepare(client, 'web')
    first = challenge(client, work)
    assert client.patch(f'{BASE}/findings/VA-050', json={'summary': 'A revised Acme claim'}).status_code == 200
    successor = prepare(client, 'web')
    assert successor['id'] != work['id']
    assert submit(client, work, signed(first)).status_code == 409
    assert submit(client, successor, signed(first)).status_code == 409
    assert successor['approval_required'] is True


def test_enrolled_mode_with_bad_configuration_fails_closed(client, isolate_settings, enrolled):
    seed(client, isolate_settings)
    enrolled(proof_webauthn_public_key='')
    work = prepare(client, 'web')
    assert work['approval_required'] is True
    assert request_challenge(client, work).status_code == 503
    assert approval(client, work).status_code == 403


def test_pin_rotation_removes_prior_authority_and_counter_is_shared_across_work(client, isolate_settings, enrolled):
    seed(client, isolate_settings)
    enrolled()
    work = prepare(client, 'web')
    assert submit(client, work, signed(challenge(client, work), sign_count=3)).status_code == 200
    another_work = prepare(client, 'web', objective='Confirm a separate Acme review plan')
    current = challenge(client, another_work)
    assert submit(client, another_work, signed(current, sign_count=3)).status_code == 403
    assert submit(client, another_work, signed(current, sign_count=4)).status_code == 200
    enrolled(proof_webauthn_credential_id=b64(b'acme-replacement-device'))
    rotated = client.get(f'{BASE}/proof-work/{work["id"]}').json()
    assert rotated['approval_required'] is True


def test_invalid_client_data_is_refused_without_a_server_error(client, isolate_settings, enrolled):
    seed(client, isolate_settings)
    enrolled()
    work = prepare(client, 'web')
    body = signed(challenge(client, work))
    body['webauthn']['credential']['response']['clientDataJSON'] = b64(b'[' * 1500 + b']' * 1500)
    response = submit(client, work, body)
    assert response.status_code == 403, response.text
    assert client.get(f'{BASE}/proof-work/{work["id"]}').json()['approval_required'] is True
