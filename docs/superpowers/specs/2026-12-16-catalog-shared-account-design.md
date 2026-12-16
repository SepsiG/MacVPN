# Team catalog: shared account (user name and password) – design

Status: approved by the maintainer on 2026-12-16. Amends [2026-10-19-team-catalog-design.md](2026-10-19-team-catalog-design.md) §6 ("The catalog never contains user credentials").

## 1. Problem

A team that signs in to a VPN with one **shared account** has to hand the user name and password to every member out of band. The catalog file is signed and encrypted with the team key, so it can carry them as safely as it already carries a shared PSK or key password (the existing "team secrets").

## 2. Decision

An **opt-in, per connection** "shared account": the publisher may include the connection's stored user name **and** password in the catalog as team secrets. Off by default. Everything else about credentials stays as it is: credential slots (members' own accounts) remain the default and are unchanged.

## 3. Publisher

- The publish wizard's "Team secrets" card offers, per selected connection that has its own stored user name and password (not a linked shared credential), the tick **"Shared account: user name and password"** (HU: „Közös fiók: felhasználónév és jelszó”), unticked.
- Shown next to it, always: whoever has the team key also has this password; the VPN server log cannot tell members apart; when a member leaves, rotate the team key first, then change the VPN password and publish it under the new key (amended 2026-12-16 after review: `rotate_team_key` refuses while a published item changed, and a password published before the rotation goes out under the old key the departed member still has).
- A connection has a shared account **or** a credential slot, never both: ticking the shared account removes that connection's slot from the selection (and the reverse), and the payload validator refuses both together.
- Both fields go together (user name and password); a stored user name without a password, or the reverse, is not offered.
- Kinds: every kind whose sign-in is a user name and password stored as the connection's own `SecretField::Username` / `SecretField::Password` (OpenVPN `auth-user-pass`, SSTP, L2TP/Cisco native account fields as stored today). The implementation lists the kinds it covers and refuses the tick elsewhere. Covered: OpenVPN with a bare `auth-user-pass`, L2TP, Cisco IPsec and SSTP; IKEv2 (its EAP identity is in the config) and WireGuard are not.
- SSTP (amended 2026-12-16): the user name is the config's `user=` value, the password the connection's stored password. Ticked, the user name goes in as the `SecretField::Username` team secret and the published config carries the credential slot placeholder (`user=slot-user`), never the plaintext user name; at connect the member's app fills it from the catalog-provided user name. The shared account supersedes the inline "Publish this SSTP user name" tick: while it is ticked that tick is neither asked for nor applied, and the payload validator refuses an SSTP shared account whose config still has a real `user=` value.
- The existing refusals stay (e.g. an inline `<auth-user-pass>` block in an OpenVPN config).

## 4. Format and compatibility

- `SecretField::Username` and `SecretField::Password` become allowed in `secret_refs`, as shared secrets of the payload, only as a pair and only without `slot`.
- The container `format` becomes **2** only when at least one connection carries a shared account; otherwise the publisher still writes format **1**, byte-identical to today. Readers accept 1 and 2.
- An older app (≤ 2.1.23) given a format 2 catalog stops with its existing "newer format – update MacVPN" refusal; it never sees a half-understood payload. The release notes and the publish wizard tell the publisher that members need 2.1.24 or newer.

## 5. Member

- On subscribe and on every applied version, a shared account is written to the connection's catalog-provided secrets in the member's vault, like the PSK / key password team secrets are. Connecting does not ask for them.
- A new version that changes them (password change) replaces them; a version that drops them removes them (the member is then asked at connect, or uses a slot if the new version has one); unsubscribing removes them.
- Editor: for a connection with a shared account, the user name / password fields and the credential selector are shown read-only with the note "Provided by the team catalog" (HU: „A csapatkatalógus adja”). Without a shared account the member's own sign-in stays editable (the 2.1.24 fix that unlocks it).
- The add-catalog preview lists "Shared accounts included: N" next to "Team secrets included".
- The connect-time credential prompt never offers to save over a catalog-provided value.

## 6. Security notes

- The secrets are inside the encrypted payload (team key), covered by the publisher's signature, and stored in the member's vault like every other secret; they are never logged, never sent to the web view except as "is set" flags, and zeroized after use as today.
- Revocation relies on the existing tools, **in this order**: rotate the team key while nothing changed since the last publish, and send the remaining members the new key; then change the password on the VPN server and in the publisher's connection, and publish a new version under the new key. Members who left keep the old file and the old password, but not the new key or the new password.
- A catalog-provided shared account never becomes an editable shared credential on the member's side: "Create from connection…" refuses it and does not offer it (review fix).

## 7. Out of scope

Per-member credentials distributed by the publisher (needs per-member encryption); member override of a shared account (the member can "Duplicate as personal connection" instead).

## 8. Testing

TDD in core (payload validation: pair only, no slot, format 1 vs 2 selection, format 2 refused by a format-1 reader path), publish (wizard input → payload), apply (write, replace, remove, unsubscribe), app-core editor (fields read-only with a shared account; editable without), UI render tests (wizard tick and warning, preview count, editor note) in EN and HU; docs EN+HU updated (user guides, how-tos, architecture, spec amendment).
