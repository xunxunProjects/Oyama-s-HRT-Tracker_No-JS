# No-JavaScript logbook

The `/nojs` section is a small, server-rendered logbook for people who browse
with JavaScript disabled, including Tor Browser at its **Safest** security
level. It uses plain HTML forms and one stylesheet. It does not load or require
any client-side JavaScript.

**Privacy comes first:** this mode is **server-readable**. Doses entered in
`/nojs` are stored unencrypted in the D1 `nojs_doses` table, so the site
operator (or anyone who obtains the database) can read them. Tor hides your
network location; it does not hide your records from the operator. Do not use
this mode if the operator must not be able to read your health data.

## Three ways to use the tracker

| Mode                   | Needs JavaScript | Who can read your health data                                                      | What it is for                                                         |
| ---------------------- | ---------------- | ---------------------------------------------------------------------------------- | ---------------------------------------------------------------------- |
| `/nojs` logbook        | No               | The server operator, and anyone with database access                               | Logging doses with JavaScript disabled                                 |
| Full browser app (`/`) | Yes              | Your browser only, unless you enable encrypted cloud backup or create a share link | The complete tracker: levels, forecasts, labs, supplies, sharing, etc. |
| [`hrt-tool`][hrt-tool] | No (terminal)    | Only you, with an encrypted local vault; Tor/I2P proxy support                     | Privacy-focused command-line access                                    |

The three options are separate clients. The `/nojs` logbook only writes to its
own `nojs_doses` table and never modifies or reads the end-to-end encrypted
`content` table used by the full app and the tool API. Records in `/nojs` do not
appear in the full browser app, and vice versa.

## What version 1 does

- Register a new account, or sign in with an existing account username and
  password.
- Sign-in supports accounts with an authenticator app (TOTP) or backup codes.
  Passkeys and admin sign-in require JavaScript and are not available in this
  mode.
- Add a dose: date, optional time, drug, dose, unit, optional route, and an
  optional note.
- View the newest 200 doses for the account, with the total count.
- Delete one dose, or clear the account's whole No-JS logbook.
- Download all No-JS doses as a JSON archive.
- Sign out, which revokes that session on the server.

### Not in version 1

- No pharmacokinetic calculation, curves, forecasts, lab results, supplies,
  year review, PDF/image export, or share links.
- No production of E2EE cloud backups or reading of the main app's encrypted
  data.
- No passkey or admin sign-in, registration 2FA setup, password change, or
  account deletion inside `/nojs`. Use the full app (with JavaScript) for
  account settings.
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
- **Account deletion covers it.** Deleting an account from the full app or the
  admin panel removes the account's rows from `nojs_doses` along with the
  other user data.
- **Strict CSP.** Responses under `/nojs` use
  `default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'self'`
  and contain no inline styles or scripts.
- **Session cookie.** The `hrt_nojs_session` cookie is `HttpOnly`,
  `SameSite=Strict`, scoped to `/nojs`, `Secure` on HTTPS, and holds an HS256
  JWT with a `purpose: 'nojs'` claim. The claim keeps it from being accepted as
  an API Bearer token. Sessions expire after 7 days, or after 3 days without
  use, and signing out deletes the session row.
- **CSRF.** Unsafe form submissions require `SameSite=Strict` plus a matching
  `Origin` host (when present) and a same-origin or absent `Sec-Fetch-Site`
  header. Cross-origin submissions are rejected with 403.
- **Passwords.** Registration uses the same username and password validation as
  the main app and stores bcrypt hashes. Sign-in uses a dummy hash for unknown
  usernames, per-IP and per-account rate limits, and the existing persistent
  `login_backoff` lockout table. Passwords are sent to the server over the
  connection, as with any server-side sign-in.
- **Output encoding.** Every dynamic value is HTML-escaped before it is placed
  in a page. Form bodies are capped at 8 KiB. Authentication pages, the
  logbook, and exports are sent with `Cache-Control: no-store` and
  `X-Robots-Tag: noindex, nofollow, noarchive`.
- **What the operator can see.** Everything in `nojs_doses` in plaintext, plus
  the account username, sign-in IP address, browser user agent, timestamps, and
  normal request logs. Standard infrastructure copies (database backups, time
  travel, request logs) can also contain this data.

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

| Method        | Path                     | Purpose                              |
| ------------- | ------------------------ | ------------------------------------ |
| `GET`         | `/nojs`                  | Landing page and privacy explanation |
| `GET`, `POST` | `/nojs/register`         | Create account                       |
| `GET`, `POST` | `/nojs/login`            | Sign in                              |
| `POST`        | `/nojs/logout`           | Revoke session and clear cookie      |
| `GET`         | `/nojs/app`              | Logbook and add-dose form            |
| `POST`        | `/nojs/doses`            | Add a dose                           |
| `POST`        | `/nojs/doses/:id/delete` | Delete one dose                      |
| `POST`        | `/nojs/doses/clear`      | Clear the whole logbook              |
| `GET`         | `/nojs/export`           | Download JSON archive                |
| `GET`         | `/nojs/style.css`        | Stylesheet                           |

Successful form submissions redirect with `303 See Other` (post/redirect/get).
`HEAD` is accepted on read-only routes.

## Deployment notes

- Apply the D1 migrations, including `migrations/0021_nojs_doses.sql`, before
  serving `/nojs`. The Docker entrypoint applies migrations automatically.
- `JWT_SECRET` must still be configured and valid. If it is missing or weak,
  `/nojs` returns a plain 503 page without exposing details.
- No additional bindings or environment variables are required.
- The Worker intercepts `/nojs` and `/nojs/*` before static assets. The rest of
  the site, API, privacy model, and service worker behavior are unchanged.

[hrt-tool]: https://github.com/xunxunProjects/Oyama-s-HRT-Tracker-Tools
