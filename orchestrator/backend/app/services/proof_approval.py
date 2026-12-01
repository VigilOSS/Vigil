"""Browser authenticator verification for current, exact proof-work approval."""
from __future__ import annotations

import hashlib
import json
import re
import secrets
import sqlite3
import time
from dataclasses import dataclass
from functools import lru_cache
from urllib.parse import urlsplit

from fastapi import HTTPException
from webauthn import generate_authentication_options, verify_authentication_response
from webauthn.helpers import (
    base64url_to_bytes,
    bytes_to_base64url,
    decode_credential_public_key,
    decoded_public_key_to_cryptography,
    options_to_json,
)
from webauthn.helpers.exceptions import WebAuthnException
from webauthn.helpers.structs import PublicKeyCredentialDescriptor, UserVerificationRequirement

from ..config import settings

_CHALLENGE_LIFETIME_SECONDS = 120
_DNS_NAME = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*')


@dataclass(frozen=True)
class Authenticator:
    origin: str
    rp_id: str
    credential_id: bytes
    public_key: bytes
    fingerprint: str


def required_for(route: str) -> bool:
    return route == 'web' and settings.proof_webauthn_enabled


def _b64(value: str) -> bytes:
    decoded = base64url_to_bytes(value)
    if not decoded or bytes_to_base64url(decoded) != value:
        raise ValueError('Expected a canonical, unpadded base64url value')
    return decoded


@lru_cache(maxsize=8)
def _authenticator(public_url: str, encoded_id: str, encoded_key: str) -> Authenticator | None:
    try:
        parsed = urlsplit(public_url)
        host = parsed.hostname or ''
        default_port = 443 if parsed.scheme == 'https' else 80
        port = parsed.port
        if (
            not (
                (parsed.scheme == 'https' and _DNS_NAME.fullmatch(host) and not host.replace('.', '').isdigit())
                or (parsed.scheme == 'http' and host == 'localhost')
            )
            or parsed.username is not None or parsed.password is not None
            or len(host) > 253 or parsed.path not in {'', '/'}
            or parsed.query or parsed.fragment or port == 0
        ):
            return None
        origin = f'{parsed.scheme}://{host}' + (f':{port}' if port is not None and port != default_port else '')
        # The browser signs the serialized origin. Accept only an origin URL and
        # its optional root slash, with canonical hostname/scheme/port spelling.
        if public_url not in {origin, origin + '/'}:
            return None
        credential_id, public_key = _b64(encoded_id), _b64(encoded_key)
        if len(credential_id) > 1023 or len(public_key) > 8192:
            return None
        decoded_public_key_to_cryptography(decode_credential_public_key(public_key))
    except (ValueError, TypeError, WebAuthnException):
        return None
    fingerprint = hashlib.sha256(f'{origin}\n{encoded_id}\n{encoded_key}'.encode()).hexdigest()
    return Authenticator(origin, host, credential_id, public_key, fingerprint)


def configured_authenticator() -> Authenticator | None:
    return _authenticator(settings.orchestrator_public_url, settings.proof_webauthn_credential_id,
                          settings.proof_webauthn_public_key)


def _require_authenticator() -> Authenticator:
    authenticator = configured_authenticator()
    if authenticator is None:
        raise HTTPException(status_code=503, detail=(
            'Authenticator approval is enabled but its pinned credential or public origin is invalid'
        ))
    return authenticator


def _context_digest(work: dict, authenticator: Authenticator) -> str:
    context = ['vigil-proof-approval/v1', work['engagement_id'], work['id'], work['binding_digest'],
               work['approval_epoch'], authenticator.fingerprint]
    return hashlib.sha256(json.dumps(context, separators=(',', ':')).encode()).hexdigest()


def _challenge_bytes(challenge_id: str, context_digest: str, expires_at: int) -> bytes:
    return hashlib.sha256(f'{challenge_id}\n{context_digest}\n{expires_at}'.encode()).digest()


def _pending_challenge(connection: sqlite3.Connection, work_id: int) -> sqlite3.Row | None:
    return connection.execute(
        'SELECT challenge_id,context_digest,expires_at FROM assessment_proof_approval_challenges '
        'WHERE work_id=?', (work_id,),
    ).fetchone()


def issue_challenge(connection: sqlite3.Connection, work: dict) -> dict:
    """The work owner checks currentness in its write transaction before issuance."""
    authenticator = _require_authenticator()
    digest = _context_digest(work, authenticator)
    now = int(time.time())
    row = _pending_challenge(connection, work['id'])
    if row and row['expires_at'] > now and row['context_digest'] == digest:
        challenge_id, expires_at = row['challenge_id'], row['expires_at']
    else:
        challenge_id, expires_at = secrets.token_urlsafe(32), now + _CHALLENGE_LIFETIME_SECONDS
        connection.execute(
            'INSERT INTO assessment_proof_approval_challenges'
            '(work_id,challenge_id,context_digest,expires_at) VALUES(?,?,?,?) '
            'ON CONFLICT(work_id) DO UPDATE SET challenge_id=excluded.challenge_id, '
            'context_digest=excluded.context_digest, expires_at=excluded.expires_at',
            (work['id'], challenge_id, digest, expires_at),
        )
    options = generate_authentication_options(
        rp_id=authenticator.rp_id,
        challenge=_challenge_bytes(challenge_id, digest, expires_at),
        allow_credentials=[PublicKeyCredentialDescriptor(id=authenticator.credential_id)],
        user_verification=UserVerificationRequirement.REQUIRED,
        timeout=(expires_at - now) * 1000,
    )
    return {
        'challenge_id': challenge_id, 'binding_digest': work['binding_digest'],
        'public_key': json.loads(options_to_json(options)),
    }


def verify_challenge(connection: sqlite3.Connection, work: dict, assertion: dict) -> dict:
    """Verify and consume inside the same writer transaction as the approval event."""
    authenticator = _require_authenticator()
    digest = _context_digest(work, authenticator)
    row = _pending_challenge(connection, work['id'])
    if (row is None or row['challenge_id'] != assertion['challenge_id']
            or row['context_digest'] != digest or row['expires_at'] <= time.time()):
        raise HTTPException(status_code=409, detail=(
            'Approval challenge was used, expired, or changed. Review the current work and try again.'
        ))
    counter = connection.execute(
        'SELECT sign_count FROM assessment_proof_approval_counters WHERE fingerprint=?',
        (authenticator.fingerprint,),
    ).fetchone()
    credential = assertion['credential']
    try:
        if _b64(credential['id']) != authenticator.credential_id:
            raise ValueError('Credential is not the pinned authenticator')
        client_data = json.loads(_b64(credential['response']['clientDataJSON']))
        if (not isinstance(client_data, dict) or client_data.get('crossOrigin', False) is not False
                or client_data.get('topOrigin', authenticator.origin) != authenticator.origin):
            raise ValueError('Approval must come from the configured top-level browser origin')
        result = verify_authentication_response(
            credential=credential,
            expected_challenge=_challenge_bytes(row['challenge_id'], digest, row['expires_at']),
            expected_rp_id=authenticator.rp_id,
            expected_origin=authenticator.origin,
            credential_public_key=authenticator.public_key,
            credential_current_sign_count=counter['sign_count'] if counter else 0,
            require_user_verification=True,
        )
    except (ValueError, TypeError, RecursionError, WebAuthnException) as exc:
        raise HTTPException(status_code=403, detail='Authenticator confirmation could not be verified') from exc
    connection.execute(
        'INSERT INTO assessment_proof_approval_counters(fingerprint,sign_count) VALUES(?,?) '
        'ON CONFLICT(fingerprint) DO UPDATE SET sign_count=excluded.sign_count',
        (authenticator.fingerprint, result.new_sign_count),
    )
    connection.execute('DELETE FROM assessment_proof_approval_challenges WHERE work_id=?', (work['id'],))
    return {
        'credential_fingerprint': authenticator.fingerprint, 'user_verified': result.user_verified,
        'sign_count': result.new_sign_count, 'binding_digest': work['binding_digest'],
        'approval_epoch': work['approval_epoch'],
    }
