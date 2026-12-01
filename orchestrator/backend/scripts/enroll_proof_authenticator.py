"""Register a localhost WebAuthn credential without a live Vigil API."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import sys
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

from webauthn import generate_registration_options, options_to_json, verify_registration_response
from webauthn.helpers import bytes_to_base64url
from webauthn.helpers.exceptions import WebAuthnException
from webauthn.helpers.structs import AuthenticatorSelectionCriteria, UserVerificationRequirement
from webauthn.registration.verify_registration_response import VerifiedRegistration

RP_ID = "localhost"
SETUP_SECONDS = 300
MAX_RESPONSE_BYTES = 64 * 1024
SCRIPT = """
const status = document.getElementById("status");
const button = document.querySelector("button");
const token = location.hash.slice(1);
history.replaceState(null, "", location.pathname);

async function send(path, value) {
  const response = await fetch(path, {
    method: "POST",
    headers: {Authorization: "Bearer " + token, "Content-Type": "application/json"},
    body: JSON.stringify(value)
  });
  if (!response.ok) throw new Error(await response.text());
  return response;
}

button.addEventListener("click", async () => {
  button.disabled = true;
  status.textContent = "Waiting for your authenticator…";
  try {
    const options = await (await send("/options", null)).json();
    const publicKey = PublicKeyCredential.parseCreationOptionsFromJSON(options);
    const credential = await navigator.credentials.create({publicKey});
    if (!credential) throw new Error("No credential was created.");
    await send("/register", credential.toJSON());
    status.textContent = "Credential registered. Return to the terminal for the Vigil configuration.";
  } catch (error) {
    status.textContent = error instanceof Error ? error.message : "Registration failed.";
    button.disabled = false;
  }
});
"""
SCRIPT_HASH = base64.b64encode(hashlib.sha256(SCRIPT.encode()).digest()).decode()
PAGE = f"""<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Vigil approval setup</title>
<h1>Vigil approval setup</h1>
<p>Register the authenticator you will use to confirm live proof approvals in Vigil.</p>
<button type="button">Register authenticator</button>
<p id="status" role="status"></p>
<script>{SCRIPT}</script>
</html>
""".encode()


class EnrollmentServer(HTTPServer):
    timeout = 0.5

    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), EnrollmentHandler)
        self.authority = f"{RP_ID}:{self.server_port}"
        self.origin = f"http://{self.authority}"
        self.token = secrets.token_urlsafe(32)
        self.deadline = time.monotonic() + SETUP_SECONDS
        self.options = generate_registration_options(
            rp_id=RP_ID, rp_name="Vigil", user_name="Vigil operator",
            authenticator_selection=AuthenticatorSelectionCriteria(
                user_verification=UserVerificationRequirement.REQUIRED,
            ),
        )
        self.credential: VerifiedRegistration | None = None

    def get_request(self):
        connection, address = super().get_request()
        connection.settimeout(2)
        return connection, address


class EnrollmentHandler(BaseHTTPRequestHandler):
    server: EnrollmentServer

    def log_message(self, format: str, *args: object) -> None:
        pass

    def reply(self, code: int, body: bytes, content_type: str = "text/plain; charset=utf-8") -> None:
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy",
                         f"default-src 'none'; script-src 'sha256-{SCRIPT_HASH}'; "
                         "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if self.headers.get_all("Host") != [self.server.authority] or self.path != "/":
            self.reply(404, b"Not found")
            return
        self.reply(200, PAGE, "text/html; charset=utf-8")

    def do_POST(self) -> None:
        authorization = self.headers.get_all("Authorization") or []
        expected = f"Bearer {self.server.token}".encode()
        if (
            self.headers.get_all("Host") != [self.server.authority]
            or self.headers.get_all("Origin") != [self.server.origin]
            or len(authorization) != 1
            or not hmac.compare_digest(authorization[0].encode(), expected)
        ):
            self.reply(403, b"Open the setup link printed in the operator terminal.")
            return
        if self.server.credential is not None or time.monotonic() >= self.server.deadline:
            self.reply(409, b"Enrollment is closed. Start a new setup from the terminal.")
            return
        if self.path == "/options":
            self.reply(200, options_to_json(self.server.options).encode(), "application/json")
            return
        if self.path != "/register":
            self.reply(404, b"Not found")
            return

        lengths = self.headers.get_all("Content-Length") or []
        if len(lengths) != 1 or not lengths[0].isascii() or not lengths[0].isdecimal() or len(lengths[0]) > 5:
            self.reply(400, b"Invalid credential response size.")
            return
        length = int(lengths[0])
        if not 0 < length <= MAX_RESPONSE_BYTES:
            self.reply(400, b"Invalid credential response size.")
            return
        try:
            credential = json.loads(self.rfile.read(length))
            if not isinstance(credential, dict):
                raise ValueError("expected an object")
            verified = verify_registration_response(
                credential=credential,
                expected_challenge=self.server.options.challenge,
                expected_rp_id=RP_ID,
                expected_origin=self.server.origin,
                require_user_verification=True,
            )
        except (ValueError, UnicodeError, OSError, WebAuthnException):
            self.reply(400, b"Credential confirmation failed. Retry with user verification enabled.")
            return
        self.server.credential = verified
        self.reply(200, b"Credential registered.")


def main() -> None:
    with EnrollmentServer() as server:
        print(f"Open {server.origin}/#{server.token} in your browser to register an authenticator.",
              file=sys.stderr, flush=True)
        while server.credential is None and time.monotonic() < server.deadline:
            server.handle_request()
        credential = server.credential
    if credential is None:
        raise SystemExit("Proof approval authenticator enrollment timed out.")
    print("VIGIL_PROOF_WEBAUTHN_ENABLED=1")
    print(f"VIGIL_PROOF_WEBAUTHN_CREDENTIAL_ID={bytes_to_base64url(credential.credential_id)}")
    print(f"VIGIL_PROOF_WEBAUTHN_PUBLIC_KEY={bytes_to_base64url(credential.credential_public_key)}")


if __name__ == "__main__":
    main()
