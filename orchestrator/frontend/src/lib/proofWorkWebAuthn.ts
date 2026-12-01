import { startProofWorkApproval, type ProofWorkAuthentication } from "./api";

function decodeBase64url(value: string): Uint8Array<ArrayBuffer> {
  return Uint8Array.from(atob(value.replace(/-/g, "+").replace(/_/g, "/")), (char) => char.charCodeAt(0));
}
function encodeBase64url(value: ArrayBuffer): string {
  const bytes = Array.from(new Uint8Array(value), (byte) => String.fromCharCode(byte)).join("");
  return btoa(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export async function verifyProofWorkApproval(
  engagementKey: string, workId: number, bindingDigest: string, signal: AbortSignal,
): Promise<ProofWorkAuthentication> {
  if (!navigator.credentials?.get) {
    throw new Error("Passkey verification is unavailable here. Open Vigil at its configured approval address in a browser that supports passkeys.");
  }
  const challenge = await startProofWorkApproval(engagementKey, workId, bindingDigest, signal);
  signal.throwIfAborted();
  if (challenge.binding_digest !== bindingDigest) {
    throw new Error("Proof work changed. Reload it before confirming approval.");
  }
  const options = challenge.public_key;
  if (options.userVerification !== "required" || !options.allowCredentials?.length) {
    throw new Error("Vigil returned invalid passkey verification options.");
  }
  let result: Credential | null;
  try {
    result = await navigator.credentials.get({
      signal,
      publicKey: {
        ...options,
        challenge: decodeBase64url(options.challenge),
        allowCredentials: options.allowCredentials.map(({ id, type }) => ({ id: decodeBase64url(id), type })),
        userVerification: "required",
      },
    });
  } catch (error) {
    if (error instanceof DOMException && error.name === "NotAllowedError") {
      throw new Error("Passkey verification was not completed. Try again to approve.");
    }
    throw error;
  }
  signal.throwIfAborted();
  if (!result || result.type !== "public-key") {
    throw new Error("Passkey verification was not completed. Try again to approve.");
  }
  const credential = result as PublicKeyCredential;
  const { clientDataJSON, authenticatorData, signature, userHandle } = credential.response as AuthenticatorAssertionResponse;
  return {
    challenge_id: challenge.challenge_id,
    credential: {
      id: credential.id,
      rawId: encodeBase64url(credential.rawId),
      type: "public-key",
      response: {
        clientDataJSON: encodeBase64url(clientDataJSON),
        authenticatorData: encodeBase64url(authenticatorData),
        signature: encodeBase64url(signature),
        ...(userHandle ? { userHandle: encodeBase64url(userHandle) } : {}),
      },
    },
  };
}
