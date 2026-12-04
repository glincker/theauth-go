# Passkey signals and conditional create

Two things keep passkeys in a password manager in step with your server: the [WebAuthn Signal API](https://developer.chrome.com/docs/identity/webauthn-signal-api), which tells the provider what to remove or rename, and [conditional create](https://developer.chrome.com/docs/identity/webauthn-conditional-create), which adds a passkey after a password sign-in without a prompt. Both need `Config.WebAuthn`. Paths below use the default `PathPrefix`, `/auth`.

## What the server provides

| Where | What |
| --- | --- |
| `POST /auth/webauthn/login/finish` with a credential id the server does not store, with `WebAuthnConfig.SignalUnknownCredentials` | The usual `401`, with body `{"code":"passkey_unknown","message":"...","rpId":"...","credentialId":"..."}` |
| `GET /auth/webauthn/signals` (session required) | `{"rpId","userId","allAcceptedCredentialIds","name","displayName"}` |
| `DELETE` and `PATCH /auth/webauthn/credentials/{id}`, with `WebAuthnConfig.SignalsInResponses` | `200` with `{"signals":{...}}` (the object above) instead of `204` with no body |
| `PasskeySignals(ctx, userID)` | The same object from Go |

All ids are unpadded base64url. `userId` is the WebAuthn user handle theauth registers (the 16 user id bytes). Passkeys imported with a foreign user handle (`UserHandleResolver`) are listed in `allAcceptedCredentialIds`, but the provider stores them under their own handle, so this `userId` does not update them.

### Unknown credential

Off by default: without `SignalUnknownCredentials` such a login answers `{"code":"webauthn_error", ...}` like any failed assertion.

A browser told a passkey is unknown may hide or delete it. Turn the option on only when this server stores every passkey of the RP ID. If app1 and app2 under `example.com`, or staging and production, share one RP ID with separate credential stores, one of them would remove passkeys the other relies on. The [security doctor](SECURITY-DOCTOR.md) reports `webauthn.unknown_signal_shared_rpid` when the option is on and the RP ID is a parent of the `BaseURL` host.

With the option on, `passkey_unknown` is sent only when storage reports that the id is absent. A storage error, a bad signature or a credential that belongs to someone else keeps the usual answer. The response repeats nothing the client did not send, apart from the public RP ID, and an id that never existed gets the same answer as a deleted one. In Go, `errors.Is(err, theauth.ErrPasskeyUnknown)` matches the error from `FinishPasskeyLogin`.

### Accepted credentials

Send the signal object only to the signed in user it describes. `signalAllAcceptedCredentials` hides every passkey missing from the list, and an empty list hides them all, which is right after the last one is deleted. `PasskeySignals` returns an error instead of a partial list. If reading the list fails after a delete or rename, the response falls back to `204`, so treat a body as optional.

## Browser code

```js
const b64url = (buf) =>
  btoa(String.fromCharCode(...new Uint8Array(buf)))
    .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

// After a failed passkey sign-in.
async function onLoginFinish(response) {
  if (response.ok) return syncPasskeys();
  const body = await response.json();
  if (body.code === 'passkey_unknown' && window.PublicKeyCredential?.signalUnknownCredential) {
    await PublicKeyCredential.signalUnknownCredential({
      rpId: body.rpId,
      credentialId: body.credentialId,
    });
  }
}

// After sign-in, and after deleting or renaming a passkey or changing the user's name.
async function syncPasskeys() {
  const response = await fetch('/auth/webauthn/signals', { credentials: 'same-origin' });
  if (!response.ok) return;
  const s = await response.json();
  if (window.PublicKeyCredential?.signalAllAcceptedCredentials) {
    await PublicKeyCredential.signalAllAcceptedCredentials({
      rpId: s.rpId,
      userId: s.userId,
      allAcceptedCredentialIds: s.allAcceptedCredentialIds,
    });
  }
  if (window.PublicKeyCredential?.signalCurrentUserDetails) {
    await PublicKeyCredential.signalCurrentUserDetails({
      rpId: s.rpId,
      userId: s.userId,
      name: s.name,
      displayName: s.displayName,
    });
  }
}

// Right after a password sign-in (needs AllowConditionalCreate).
async function upgradeToPasskey() {
  const caps = await window.PublicKeyCredential?.getClientCapabilities?.();
  if (!caps?.conditionalCreate) return;
  const begin = await fetch('/auth/webauthn/register/begin?mediation=conditional', {
    method: 'POST',
    credentials: 'same-origin',
  });
  if (!begin.ok) return;
  const { publicKey } = await begin.json();
  let cred;
  try {
    cred = await navigator.credentials.create({
      publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(publicKey),
      mediation: 'conditional',
    });
  } catch {
    return; // The provider declined. Say nothing to the user.
  }
  await fetch('/auth/webauthn/register/finish', {
    method: 'POST',
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      id: cred.id,
      rawId: b64url(cred.rawId),
      type: cred.type,
      response: {
        clientDataJSON: b64url(cred.response.clientDataJSON),
        attestationObject: b64url(cred.response.attestationObject),
        transports: cred.response.getTransports?.() ?? [],
      },
    }),
  });
}
```

## Conditional create

An automatic passkey upgrade registers with the user presence and user verification flags clear. WebAuthn Level 3 allows that only when the ceremony was requested with conditional mediation.

```go
WebAuthn: &theauth.WebAuthnConfig{
    RPID: "example.com", RPDisplayName: "Example", RPOrigins: []string{"https://example.com"},
    AllowConditionalCreate:  true,
    ConditionalCreateWindow: 5 * time.Minute, // the default
},
```

Ask for it with `?mediation=conditional` on `POST /auth/webauthn/register/begin`, or the JSON body `{"mediation":"conditional"}`. The options then carry `"mediation":"conditional"`, require a discoverable credential and, like every registration, exclude the user's existing passkeys.

The server accepts it only when all of these hold, at begin and again at finish:

- `AllowConditionalCreate` is on.
- The caller has a full session whose `AuthMethods` include `pwd`.
- That session was created, and its `AuthTime` is, within `ConditionalCreateWindow`. A later second factor on an old session and a persistent session refresh do not reopen the window. The session record keeps one authentication time, so an old password session that is stepped up and then replaced by `RotateSession` does count as new.
- The finish request comes from the session that began the ceremony.

Every other registration, and every login, still requires user presence.

| Code | Status | Meaning |
| --- | --- | --- |
| `conditional_create_disabled` | 403 | `AllowConditionalCreate` is off. |
| `conditional_create_not_allowed` | 403 | No recent password sign-in in this session, or a different session finished. |

From Go, use `BeginConditionalPasskeyRegistration(ctx, session)` and `FinishConditionalPasskeyRegistration(ctx, session, ...)`. `FinishPasskeyRegistration` also works when its context carries the session, as it does behind `RequireAuth`.

Limits:

- `New` refuses `AllowConditionalCreate` together with `RequireUserVerification`, because a conditional create reports no user verification.
- The storage must persist `Session.AuthMethods` and `AuthTime` (the built in stores do). Otherwise every conditional ceremony is refused.
- The server cannot tell whether the browser really used conditional mediation. Within the window, a script that holds the session can register a passkey without a user gesture.
- Challenges are held in process memory, as for every passkey ceremony.

## Audit and notices

Registration and removal emit `passkey.registered` (with `conditional: true` for a conditional create) and `passkey.deleted`, and rename emits `passkey.renamed`. With [sign-in notices](./signin-notices.md) on, `passkey_added` and `passkey_removed` are sent, including for a conditional create.
