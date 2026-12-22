# No-JavaScript logbook

The `/nojs` section is a small, server-rendered logbook and account panel for
people who browse with JavaScript disabled, including Tor Browser at its
**Safest** security level and I2P browsers with JavaScript turned off. It uses
plain HTML forms and one stylesheet. It does not load or require any
client-side JavaScript.

**Privacy comes first:** this mode is **server-readable**. Doses entered in
`/nojs` are stored unencrypted in the D1 `nojs_doses` table, so the site
operator (or anyone who obtains the database) can read them. Tor and I2P hide
your network location; they do not hide your records from the operator. Do not
use this mode if the operator must not be able to read your health data.

## Three ways to use the tracker

| Mode                   | Needs JavaScript | Who can read your health data                                                      | What it is for                                                         |
| ---------------------- | ---------------- | ---------------------------------------------------------------------------------- | ---------------------------------------------------------------------- |
| `/nojs` logbook        | No               | The server operator, and anyone with database access                               | Logging doses and managing the account with JavaScript disabled        |
| Full browser app (`/`) | Yes              | Your browser only, unless you enable encrypted cloud backup or create a share link | The complete tracker: levels, forecasts, labs, supplies, sharing, etc. |
| [`hrt-tool`][hrt-tool] | No (terminal)    | Only you, with an encrypted local vault; Tor/I2P proxy support                     | Privacy-focused command-line access                                    |

The three options are separate clients. The `/nojs` logbook only writes to its
own `nojs_doses` table and never modifies or reads the end-to-end encrypted
`content` table used by the full app and the tool API. Records in `/nojs` do not
appear in the full browser app, and vice versa. They do share the same account:
username, password, TOTP secret, backup codes, and sessions in the `users`,
`sessions`, and `backup_codes` tables.

## What this version does

- Register a new account, or sign in with an existing account username and
  password.
- Sign-in supports accounts with an authenticator app (TOTP) or backup codes.
  Passkeys and admin sign-in require JavaScript and are not available in this
  mode. A passkey-only account can sign in here only with an unused backup code.
- Add a dose: date, optional time, drug, dose, unit, optional route, and an
  optional note.
- View the newest 200 doses for the account, with the total count.
- Delete one dose, or clear the account's whole No-JS logbook.
- Download all No-JS doses as a JSON archive.
- Sign out, which revokes that session on the server.
- Account settings at `/nojs/account`:
  - Change the password. This signs out every other session for the account and
    keeps the current one signed in.
  - Regenerate backup codes. The new codes are shown once; the old set stops
    working immediately.
  - Delete the account. This removes the same account data as deleting it in
    the full app, signs out all sessions, and redirects to `/nojs?deleted=1`.
- Changing the password, regenerating backup codes, and deleting the account
  require the current password and, when the account has any second factor
  (TOTP, a passkey, or unused backup codes), a current authenticator code or
  backup code.

### Not in this version

- No pharmacokinetic calculation, curves, forecasts, lab results, supplies,
  year review, PDF/image export, or share links.
- No production of E2EE cloud backups or reading of the main app's encrypted
  data.
- No passkey sign-in, admin sign-in, TOTP or passkey setup, display-name or
  avatar editing, or session listing inside `/nojs`. Use the full app (with
  JavaScript) for those.
- No import of the JSON export into the full app or `hrt-tool`. The export is a
  plain archive, not a migration format.
- The interface is English only.

## Privacy and security properties

- **Plaintext by design.** `nojs_doses` stores the fields listed above plus a
  random row id and a creation timestamp. `users`, `sessions`, and
  `login_backoff` are shared with the existing app; signing in here creates a
  normal row in `sessions` (with IP address and browser user agent, like any
  other sign-in).
- **Separate storage.** `nojs_doses` is not the encrypted `content` table.
  Existing browser `localStorage` data and encrypted cloud backups stay
  separate and are not changed by this mode.
- **Account deletion covers it.** Deleting an account from `/nojs/account`, the
  full app, or the admin panel removes the account's rows from `nojs_doses`
  along with the other user data and records an anonymous entry in
  `deletion_log`.
- **Strict CSP.** Responses under `/nojs` use
  `default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'self'`
  and contain no inline styles or scripts.
- **Session cookie.** The `hrt_nojs_session` cookie is `HttpOnly`,
  `SameSite=Strict`, scoped to `/nojs`, `Secure` on HTTPS, and holds an HS256
  JWT with a `purpose: 'nojs'` claim. The claim keeps it from being accepted as
  an API Bearer token. Sessions expire after 7 days, or after 3 days without
  use, and signing out deletes the session row. Changing the password or
  deleting the account revokes the relevant session rows.
- **CSRF.** Unsafe form submissions require `SameSite=Strict` plus a
  `Sec-Fetch-Site` header that is absent, `same-origin`, or `none`, and a
  matching `Origin` host when an `Origin` value is present. Browsers with
  JavaScript disabled send `Origin: null` on same-origin form submissions, so
  that specific case is accepted only when `Sec-Fetch-Site` is `same-origin`.
  Cross-origin submissions, and `Origin: null` without same-origin fetch
  metadata, are rejected with 403. `/nojs` responses also set
  `Referrer-Policy: same-origin` (never sending referrers cross-origin).
- **Passwords.** Registration and password changes use the same username and
  password validation as the main app and store bcrypt hashes. Sign-in uses a
  dummy hash for unknown usernames, rate limits, and the existing persistent
  `login_backoff` lockout table. Passwords are sent to the server over the
  connection, as with any server-side sign-in.
- **Second factors.** Authenticator codes and backup codes are checked with the
  same replay protection as the full app. Backup codes are stored only as HMAC
  hashes and are shown once when generated.
- **Rate limits without a client IP.** When no trusted client IP is available
  (for example behind an anonymizing proxy or on an I2P eepsite), `/nojs` does
  not put every visitor into one shared sign-in bucket. Sign-in still enforces
  the per-account limit and persistent lockout; new registrations share a
  looser 30-per-minute emergency limit. See the deployment notes below.
- **Output encoding.** Every dynamic value is HTML-escaped before it is placed
  in a page. Form bodies are capped at 8 KiB. Authentication pages, the
  logbook, account pages, and exports are sent with `Cache-Control: no-store`
  and `X-Robots-Tag: noindex, nofollow, noarchive`.
- **What the operator can see.** Everything in `nojs_doses` in plaintext, plus
  the account username, sign-in IP address, browser user agent, timestamps, and
  normal request logs. Standard infrastructure copies (database backups, time
  travel, request logs) can also contain this data. Truncating logs and limiting
  backup retention is the operator's responsibility.

If you need protection from the operator, self-host the service, or keep your
data in the encrypted local vault of [`hrt-tool`][hrt-tool] or the full browser
app.

## JSON export format

`GET /nojs/export` downloads `hrt-nojs-export.json`:

```json
{
  "format": "hrt-nojs-log",
  "version": 1,
  "exported_at": "2026-12-23T00:00:00.000Z",
  "notice": "Server-readable No-JS logbook export. ...",
  "account": { "username": "example" },
  "doses": [
    {
      "taken_date": "2026-12-23",
      "taken_time": "09:00",
      "drug": "Estradiol valerate",
      "dose": 4,
      "unit": "mg",
      "route": "injection",
      "note": ""
    }
  ]
}
```

The file is plain text and unencrypted. It is a complete copy of that account's
No-JS logbook, ordered oldest first for readability.

## Routes

| Method        | Path                         | Purpose                              |
| ------------- | ---------------------------- | ------------------------------------ |
| `GET`         | `/nojs`                      | Landing page and privacy explanation |
| `GET`, `POST` | `/nojs/register`             | Create account                       |
| `GET`, `POST` | `/nojs/login`                | Sign in                              |
| `POST`        | `/nojs/logout`               | Revoke session and clear cookie      |
| `GET`         | `/nojs/app`                  | Logbook and add-dose form            |
| `POST`        | `/nojs/doses`                | Add a dose                           |
| `POST`        | `/nojs/doses/:id/delete`     | Delete one dose                      |
| `POST`        | `/nojs/doses/clear`          | Clear the whole logbook              |
| `GET`         | `/nojs/export`               | Download JSON archive                |
| `GET`         | `/nojs/account`              | Account settings                     |
| `POST`        | `/nojs/account/password`     | Change password                      |
| `POST`        | `/nojs/account/backup-codes` | Regenerate backup codes              |
| `POST`        | `/nojs/account/delete`       | Delete account                       |
| `GET`         | `/nojs/style.css`            | Stylesheet                           |

Successful form submissions redirect with `303 See Other` (post/redirect/get).
`HEAD` is accepted on read-only routes.

## Deployment notes

- Apply the D1 migrations, including `migrations/0021_nojs_doses.sql`, before
  serving `/nojs`. The Docker entrypoint applies migrations automatically.
- `JWT_SECRET` must still be configured and valid. If it is missing or weak,
  `/nojs` returns a plain 503 page without exposing details.
- No additional bindings or environment variables are required. The Worker
  intercepts `/nojs` and `/nojs/*` before static assets. The rest of the site,
  API, privacy model, and service worker behavior are unchanged.
- **Reverse proxies, Tor onion services, and I2P eepsites.** Proxy your public
  HTTP or HTTPS endpoint to the Worker (or to the Docker port) as usual.
  Browsers must accept cookies for the `/nojs` path; JavaScript can stay fully
  disabled. A `.onion` or `.i2p` site served over plain HTTP works with the
  default configuration. If TLS is terminated by a reverse proxy, make sure
  the proxy sends the public scheme so cookies are marked `Secure`, and keep
  the proxy from exposing internal headers.
- **Client IP rate limits.** `/nojs` only uses an IP address for rate limiting
  when `TRUSTED_IP_SOURCE` is configured (`cf` behind Cloudflare, or
  `x-forwarded-for`/`xff` behind your own proxy). Only enable the
  `x-forwarded-for`/`xff` mode when the proxy overwrites or appends the header
  and clients cannot spoof it; otherwise attackers can rotate fake IPs to evade
  limits. With no trusted IP, sign-in skips the per-IP bucket and relies on the
  per-account limit plus persistent lockout, while new registrations share the
  30-per-minute emergency bucket. On a busy public anonymizing proxy, that
  shared registration bucket may be reached; operators who can safely identify
  clients should configure `TRUSTED_IP_SOURCE`, and users can register from a
  non-anonymized connection and then sign in through Tor or I2P.
- **Backups and retention.** D1 Time Travel, database backups, and Worker
  request logs can retain No-JS records and sign-in metadata after deletion.
  Configure their retention according to your threat model, and never place
  `/nojs` data in the encrypted backup path by accident: it is a separate table
  on purpose.

[hrt-tool]: https://github.com/xunxunProjects/Oyama-s-HRT-Tracker-Tools
