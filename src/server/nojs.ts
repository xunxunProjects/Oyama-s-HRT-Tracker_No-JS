import bcrypt from 'bcryptjs';
import { SignJWT, jwtVerify } from 'jose';
import type { Env } from './env';
import { deleteOwnAccount } from './accountDeletion';
import { checkRateLimit, passwordCheckAllowed } from './rateLimit';
import { getClientIP, readSmallBody } from './requestInput';
import { consumeTOTP, generateAndStoreBackupCodes, verifyAndConsumeBackupCode } from './totp';
import { checkStepUp } from './stepUp';
import { isMemorialAccount, MEMORIAL_MESSAGE } from './userHelpers';
import { reservedForAdmin, validatePassword, validateUsername } from './validation';
import { NOJS_CSS } from './nojsStyles';

/**
 * Server-rendered, JavaScript-free dose logbook at /nojs.
 *
 * Unlike the main app, records entered here are stored as plaintext rows in
 * `nojs_doses` so the server can render them without running any client-side
 * code. This mode is deliberately separate from the end-to-end encrypted
 * `content` table and is clearly labelled as server-readable.
 */

const COOKIE_NAME = 'hrt_nojs_session';
const SESSION_TTL_SECONDS = 7 * 24 * 60 * 60;
const SESSION_IDLE_SECONDS = 3 * 24 * 60 * 60;
const SESSION_TOUCH_SECONDS = 300;
const MAX_FORM_BYTES = 8192;
const RECENT_DOSE_LIMIT = 200;
const MAX_DOSE = 100000;
const DUMMY_HASH = '$2a$10$CCCCCCCCCCCCCCCCCCCCC.O0D3I6./CCCCCCCCCCCCCCCCCCCCCCC';
const TOOLS_URL = 'https://github.com/xunxunProjects/Oyama-s-HRT-Tracker-Tools';

const NOJS_CSP =
    "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'self'";

type WithSecurityHeaders = (response: Response) => Response;

interface Ctx {
    request: Request;
    env: Env;
    url: URL;
    jwtSecret: string;
    withSecurityHeaders: WithSecurityHeaders;
}

interface NojsSession {
    sid: string;
    userId: string;
    username: string;
}

interface DoseFormState {
    takenDate: string;
    takenTime: string;
    drug: string;
    dose: string;
    unit: string;
    route: string;
    note: string;
}

interface DoseRow {
    id: string;
    taken_date: string;
    taken_time: string;
    drug: string;
    dose: number;
    unit: string;
    route: string;
    note: string;
}

interface UserRow {
    id: string;
    username: string;
    password_hash: string;
    totp_secret: string | null;
    created_at?: number | null;
}

interface BackoffRow {
    failed_attempts: number;
    locked_until: number | null;
}

type LoginTwoFactorMethod = 'totp' | 'backup';
type FormRead = { ok: true; params: URLSearchParams } | { ok: false; tooLarge: boolean };

const UNITS: ReadonlyArray<readonly [string, string]> = [
    ['mg', 'mg'],
    ['g', 'g'],
    ['mL', 'mL'],
    ['tablet', 'tablet(s)'],
    ['patch', 'patch(es)'],
    ['puff', 'puff(s)'],
];

const ROUTES: ReadonlyArray<readonly [string, string]> = [
    ['injection', 'Injection'],
    ['oral', 'Oral'],
    ['sublingual', 'Sublingual'],
    ['transdermal', 'Transdermal'],
    ['nasal', 'Nasal'],
    ['other', 'Other'],
];

function escapeHtml(value: string): string {
    return value
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
}

function notice(kind: 'error' | 'warning' | 'info' | 'success', message: string, title?: string): string {
    const role = kind === 'error' ? 'alert' : 'status';
    return `<div class="alert ${kind}" role="${role}">${
        title ? `<strong>${escapeHtml(title)}</strong>` : ''
    }<p>${escapeHtml(message)}</p></div>`;
}

function layout(title: string, main: string, navUser?: string): string {
    const nav = navUser
        ? `<span class="who">Signed in as <strong>${escapeHtml(navUser)}</strong></span>
                <a href="/nojs/account">Account</a>
                <form method="post" action="/nojs/logout" class="inline-form"><button type="submit" class="link-button">Sign out</button></form>`
        : `<a href="/nojs/login">Sign in</a>
                <a href="/nojs/register">Create account</a>`;
    return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>${escapeHtml(title)} · HRT Log (No JavaScript)</title>
<link rel="stylesheet" href="/nojs/style.css">
</head>
<body>
<header class="site-header">
    <div class="header-inner">
        <a class="brand" href="/nojs">HRT Log <span class="tag">No JavaScript</span></a>
        <nav class="site-nav" aria-label="Primary">
                ${nav}
                <a href="/">Full app (JS)</a>
                <a href="${TOOLS_URL}" rel="noopener noreferrer">hrt-tool</a>
        </nav>
    </div>
</header>
<main id="main">
${main}
</main>
<footer>
    <p>No-JavaScript mode stores your logbook in plaintext on this server. <a href="/nojs">About this mode</a></p>
</footer>
</body>
</html>`;
}

function secureResponse(ctx: Ctx, response: Response, options: { cache: string; noindex?: boolean }): Response {
    const secured = ctx.withSecurityHeaders(response);
    secured.headers.set('Content-Security-Policy', NOJS_CSP);
    // Global no-referrer makes browsers submit forms with `Origin: null`, which
    // defeats Origin-based CSRF checks. Same-origin keeps referrers off other
    // sites while preserving a real Origin header on same-origin form POSTs.
    secured.headers.set('Referrer-Policy', 'same-origin');
    secured.headers.set('Cache-Control', options.cache);
    if (options.cache === 'no-store') secured.headers.set('Pragma', 'no-cache');
    if (options.noindex) secured.headers.set('X-Robots-Tag', 'noindex, nofollow, noarchive');
    return secured;
}

function htmlResponse(
    ctx: Ctx,
    document: string,
    status: number,
    options: { cache?: string; noindex?: boolean; headers?: Record<string, string> } = {},
): Response {
    const body = ctx.request.method === 'HEAD' ? null : document;
    return secureResponse(
        ctx,
        new Response(body, {
            status,
            headers: { 'Content-Type': 'text/html; charset=utf-8', ...(options.headers ?? {}) },
        }),
        { cache: options.cache ?? 'no-store', noindex: options.noindex ?? true },
    );
}

function htmlPage(
    ctx: Ctx,
    options: {
        title: string;
        main: string;
        navUser?: string;
        status?: number;
        cache?: string;
        noindex?: boolean;
        headers?: Record<string, string>;
    },
): Response {
    const document = layout(options.title, options.main, options.navUser);
    return htmlResponse(ctx, document, options.status ?? 200, options);
}

function redirect(ctx: Ctx, location: string, headers?: Record<string, string>): Response {
    return secureResponse(
        ctx,
        new Response(null, { status: 303, headers: { Location: location, ...(headers ?? {}) } }),
        { cache: 'no-store', noindex: true },
    );
}

function renderErrorPage(
    ctx: Ctx,
    status: number,
    title: string,
    message: string,
    headers?: Record<string, string>,
): Response {
    return htmlPage(ctx, {
        title,
        status,
        headers,
        main: `<h1>${escapeHtml(title)}</h1>
${notice('error', message)}
<p><a href="/nojs">Back to the No-JavaScript logbook</a></p>`,
    });
}

function forbidden(ctx: Ctx): Response {
    return renderErrorPage(
        ctx,
        403,
        'Request blocked',
        'This form submission was blocked because it did not come from this site.',
    );
}

function rateLimited(ctx: Ctx, message: string, retryAfterSeconds = 60): Response {
    return htmlPage(ctx, {
        title: 'Too many requests',
        status: 429,
        headers: { 'Retry-After': String(retryAfterSeconds) },
        main: `<h1>Too many requests</h1>
${notice('error', message)}
<p><a href="/nojs">Back to the No-JavaScript logbook</a></p>`,
    });
}

function methodNotAllowed(ctx: Ctx, allow: string): Response {
    return htmlPage(ctx, {
        title: 'Method not allowed',
        status: 405,
        headers: { Allow: allow },
        main: `<h1>Method not allowed</h1>
<p>That request method is not supported for this page.</p>
<p><a href="/nojs">Back to the No-JavaScript logbook</a></p>`,
    });
}

function notFound(ctx: Ctx, navUser?: string): Response {
    return htmlPage(ctx, {
        title: 'Page not found',
        status: 404,
        navUser,
        main: `<h1>Page not found</h1>
<p>The page you requested does not exist.</p>
<p><a href="/nojs">Back to the No-JavaScript logbook</a></p>`,
    });
}

function isSameOriginPost(ctx: Ctx): boolean {
    const fetchSite = ctx.request.headers.get('Sec-Fetch-Site');
    if (fetchSite && fetchSite !== 'same-origin' && fetchSite !== 'none') return false;

    const origin = ctx.request.headers.get('Origin');
    if (origin === 'null') {
        // Browsers with JavaScript disabled submit same-origin forms with an
        // opaque Origin ("null"). Only accept it when Fetch Metadata still
        // proves the request came from this origin.
        return fetchSite === 'same-origin';
    }
    if (origin) {
        try {
            if (new URL(origin).host !== ctx.url.host) return false;
        } catch {
            return false;
        }
    }
    return true;
}

async function readForm(request: Request): Promise<FormRead> {
    const body = await readSmallBody(request, MAX_FORM_BYTES);
    if (!body.ok) return { ok: false, tooLarge: body.tooLarge };
    try {
        const text = new TextDecoder('utf-8', { fatal: true }).decode(body.bytes);
        return { ok: true, params: new URLSearchParams(text) };
    } catch {
        return { ok: false, tooLarge: false };
    }
}

function getCookie(request: Request, name: string): string | null {
    const header = request.headers.get('Cookie');
    if (!header) return null;
    for (const part of header.split(';')) {
        const eq = part.indexOf('=');
        if (eq === -1) continue;
        if (part.slice(0, eq).trim() !== name) continue;
        const raw = part.slice(eq + 1).trim();
        if (!raw) return null;
        try {
            return decodeURIComponent(raw);
        } catch {
            return null;
        }
    }
    return null;
}

function cookieSuffix(url: URL): string {
    return url.protocol === 'https:' ? '; Secure' : '';
}

function clearSessionCookie(url: URL): string {
    return `${COOKIE_NAME}=; Path=/nojs; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT; HttpOnly; SameSite=Strict${cookieSuffix(url)}`;
}

function jwtKey(secret: string): Uint8Array {
    return new TextEncoder().encode(secret);
}

async function loadSession(ctx: Ctx): Promise<NojsSession | null> {
    const token = getCookie(ctx.request, COOKIE_NAME);
    if (!token) return null;

    let payload: Record<string, unknown>;
    try {
        const verified = await jwtVerify(token, jwtKey(ctx.jwtSecret), { algorithms: ['HS256'] });
        payload = verified.payload;
    } catch {
        return null;
    }

    if (
        payload.purpose !== 'nojs' ||
        typeof payload.sub !== 'string' ||
        typeof payload.sid !== 'string' ||
        typeof payload.username !== 'string'
    ) {
        return null;
    }

    const row = await ctx.env.DB.prepare('SELECT user_id, created_at, last_used_at FROM sessions WHERE id = ?')
        .bind(payload.sid)
        .first<{ user_id: string; created_at: number; last_used_at: number }>();
    if (!row || row.user_id !== payload.sub) return null;

    const now = Math.floor(Date.now() / 1000);
    if (now - Number(row.created_at) > SESSION_TTL_SECONDS) return null;
    if (now - Number(row.last_used_at) > SESSION_IDLE_SECONDS) return null;

    if (now - Number(row.last_used_at) > SESSION_TOUCH_SECONDS) {
        await ctx.env.DB.prepare('UPDATE sessions SET last_used_at = ? WHERE id = ?').bind(now, payload.sid).run();
    }

    return { sid: payload.sid, userId: payload.sub, username: payload.username };
}

async function issueSessionCookie(ctx: Ctx, userId: string, username: string): Promise<string> {
    const sid = crypto.randomUUID();
    const userAgent = (ctx.request.headers.get('User-Agent') || 'Unknown').slice(0, 500);
    const ip = getClientIP(ctx.request, ctx.env) ?? 'unknown';
    await ctx.env.DB.prepare('INSERT INTO sessions (id, user_id, device_info, ip) VALUES (?, ?, ?, ?)')
        .bind(sid, userId, userAgent, ip)
        .run();

    const token = await new SignJWT({ sub: userId, username, role: 'user', sid, purpose: 'nojs' })
        .setProtectedHeader({ alg: 'HS256' })
        .setIssuedAt()
        .setExpirationTime('7d')
        .sign(jwtKey(ctx.jwtSecret));

    return `${COOKIE_NAME}=${token}; Path=/nojs; Max-Age=${SESSION_TTL_SECONDS}; HttpOnly; SameSite=Strict${cookieSuffix(ctx.url)}`;
}

function requireLogin(ctx: Ctx): Response {
    return redirect(ctx, '/nojs/login', { 'Set-Cookie': clearSessionCookie(ctx.url) });
}

async function getBackoff(env: Env, account: string): Promise<BackoffRow | null> {
    return env.DB.prepare('SELECT failed_attempts, locked_until FROM login_backoff WHERE account = ?')
        .bind(account)
        .first<BackoffRow>();
}

async function recordLoginMiss(env: Env, account: string, nowSeconds: number): Promise<void> {
    await env.DB.prepare(
        `INSERT INTO login_backoff (account, failed_attempts, locked_until) VALUES (?, 1, NULL)
         ON CONFLICT(account) DO UPDATE SET
             failed_attempts = failed_attempts + 1,
             locked_until = CASE WHEN failed_attempts + 1 >= 5
                 THEN MAX(COALESCE(locked_until, 0), ? + MIN(900 * (1 << MIN(failed_attempts - 4, 2)), 3600))
                 ELSE locked_until END`,
    )
        .bind(account, nowSeconds)
        .run();
}

async function clearLoginMisses(env: Env, account: string): Promise<void> {
    await env.DB.prepare('DELETE FROM login_backoff WHERE account = ?').bind(account).run();
}

function noticeForTwoFactor(method: LoginTwoFactorMethod): string {
    if (method === 'totp') {
        return notice(
            'info',
            'Enter the 6-digit code from your authenticator app, or one of your backup codes.',
            'Two-factor code required',
        );
    }
    return notice(
        'info',
        'This account has passkeys. Passkeys require JavaScript, so enter one of your backup codes to sign in here.',
        'Backup code required',
    );
}

function renderLanding(ctx: Ctx): Response {
    const deletedNotice =
        ctx.url.searchParams.get('deleted') === '1'
            ? notice('success', 'Your account and all of its data were deleted.', 'Account deleted')
            : '';
    const main = `<section class="hero">
    <p class="eyebrow">Server-readable convenience mode</p>
    <h1>HRT logbook without JavaScript</h1>
    <p class="lede">Log doses with plain HTML forms. This page works with JavaScript disabled, including Tor Browser at its Safest security level and I2P browser profiles with JavaScript turned off.</p>
    <div class="actions">
        <a class="button primary" href="/nojs/login">Sign in</a>
        <a class="button" href="/nojs/register">Create account</a>
    </div>
</section>
${deletedNotice}

<div class="alert warning" role="note">
    <strong>Privacy warning: this mode is server-readable.</strong>
    <p>Doses you enter here are stored <strong>unencrypted</strong> in this site's database and can be read by the site operator, or by anyone who gains access to that database. Tor hides your network location; it does not hide your records from the operator.</p>
    <p>If the operator must not be able to read your health data, use <a href="${TOOLS_URL}" rel="noopener noreferrer">hrt-tool</a> with a local encrypted vault instead, or use the <a href="/">full browser app</a> with JavaScript enabled.</p>
</div>

<section class="grid-3">
    <article class="card">
        <p class="pill warn">You are here</p>
        <h2>No-JS logbook</h2>
        <ul>
            <li>Add, view, and delete doses</li>
            <li>Download a JSON export</li>
            <li>Works without JavaScript</li>
            <li>Records are readable by the server operator</li>
        </ul>
    </article>
    <article class="card">
        <p class="pill">Requires JavaScript</p>
        <h2>Full browser app</h2>
        <p>The main tracker keeps records locally in your browser and encrypts cloud backups and share links end-to-end. It cannot run while JavaScript is disabled.</p>
        <p><a href="/">Open the full app</a></p>
    </article>
    <article class="card">
        <p class="pill ok">Local encryption</p>
        <h2>hrt-tool</h2>
        <p>A command-line client with an encrypted local vault, Tor/I2P proxy support, and encrypted snapshot sync. Use it when privacy from the server operator matters.</p>
        <p><a href="${TOOLS_URL}" rel="noopener noreferrer">Get hrt-tool on GitHub</a></p>
    </article>
</section>

<section class="card">
    <h2>What this version does</h2>
    <p>This No-JS mode is intentionally small. It stores a dose logbook on the server so the pages can be rendered without any JavaScript. It uses the same account as the main app, including accounts with an authenticator app or backup codes.</p>
    <ul>
        <li>Register and sign in with a username, password, and optional authenticator or backup code</li>
        <li>Add doses with date, time, drug, dose, unit, route, and a short note</li>
        <li>Delete single doses or clear the whole logbook</li>
        <li>Export the logbook as a JSON file</li>
        <li>Change your password, regenerate backup codes, or delete your account</li>
    </ul>
    <p class="muted">Not included yet: forecasts, charts, labs, supplies, sharing, PDF or image export, passkey sign-in, account data import, and languages other than English. The JSON export is a plain archive and is not automatically imported anywhere.</p>
</section>`;

    return htmlPage(ctx, {
        title: 'HRT logbook without JavaScript',
        main,
        cache: 'public, max-age=60',
        noindex: false,
    });
}

function renderRegister(ctx: Ctx, options: { username?: string; error?: string; status?: number } = {}): Response {
    const main = `<h1>Create an account</h1>
${notice(
    'warning',
    'Doses you add in this No-JS logbook are stored unencrypted on the server and can be read by the site operator. For local encryption, use hrt-tool instead.',
    'Server-readable mode',
)}
${options.error ? notice('error', options.error, 'Could not create account') : ''}
<section class="card form-narrow">
    <form method="post" action="/nojs/register">
        <div class="field">
            <label for="username">Username</label>
            <input id="username" name="username" type="text" required maxlength="32" autocomplete="username" value="${escapeHtml(
                options.username ?? '',
            )}">
            <span class="hint">You can use the same account as the main app.</span>
        </div>
        <div class="field">
            <label for="password">Password</label>
            <input id="password" name="password" type="password" required maxlength="128" autocomplete="new-password">
        </div>
        <div class="field">
            <label for="confirm">Confirm password</label>
            <input id="confirm" name="confirm" type="password" required maxlength="128" autocomplete="new-password">
        </div>
        <button type="submit" class="button primary">Create account</button>
    </form>
    <p class="muted">Already have an account? <a href="/nojs/login">Sign in</a>.</p>
</section>`;
    return htmlPage(ctx, { title: 'Create account', main, status: options.status ?? 200 });
}

function renderLogin(
    ctx: Ctx,
    options: {
        username?: string;
        error?: string;
        needs2FA?: LoginTwoFactorMethod;
        status?: number;
        headers?: Record<string, string>;
    } = {},
): Response {
    const codeRequired = options.needs2FA ? ' required' : '';
    const codeLabel = options.needs2FA ? 'Authenticator or backup code' : 'Authenticator or backup code (if enabled)';
    const main = `<h1>Sign in</h1>
${notice(
    'warning',
    'Signing in here uses the server-readable No-JS logbook. Health data stored in this mode is not end-to-end encrypted and can be read by the site operator. The main JS app and hrt-tool keep their existing privacy model.',
    'Before you sign in',
)}
${options.needs2FA ? noticeForTwoFactor(options.needs2FA) : ''}
${options.error ? notice('error', options.error, 'Sign-in failed') : ''}
<section class="card form-narrow">
    <form method="post" action="/nojs/login">
        <div class="field">
            <label for="username">Username</label>
            <input id="username" name="username" type="text" required maxlength="32" autocomplete="username" value="${escapeHtml(
                options.username ?? '',
            )}">
        </div>
        <div class="field">
            <label for="password">Password</label>
            <input id="password" name="password" type="password" required maxlength="128" autocomplete="current-password">
        </div>
        <div class="field">
            <label for="code">${codeLabel}</label>
            <input id="code" name="code" type="text" inputmode="numeric" maxlength="32" autocomplete="one-time-code"${codeRequired}>
            <span class="hint">Required only when two-factor authentication or passkeys are enabled on the account. Passkeys themselves require JavaScript.</span>
        </div>
        <button type="submit" class="button primary">Sign in</button>
    </form>
    <p class="muted">No account yet? <a href="/nojs/register">Create one</a>. Admin and passkey sign-in require JavaScript.</p>
</section>`;
    return htmlPage(ctx, {
        title: 'Sign in',
        main,
        status: options.status ?? 200,
        headers: options.headers,
    });
}

function todayIso(): string {
    return new Date().toISOString().slice(0, 10);
}

function emptyDoseForm(): DoseFormState {
    return {
        takenDate: todayIso(),
        takenTime: '',
        drug: '',
        dose: '',
        unit: 'mg',
        route: '',
        note: '',
    };
}

function formatDose(dose: number): string {
    if (!Number.isFinite(dose)) return '';
    if (Number.isInteger(dose)) return String(dose);
    return dose.toFixed(3).replace(/0+$/, '').replace(/\.$/, '');
}

function optionList(
    options: ReadonlyArray<readonly [string, string]>,
    selected: string,
    includeEmpty?: string,
): string {
    const items = options
        .map(
            ([value, label]) =>
                `<option value="${escapeHtml(value)}"${value === selected ? ' selected' : ''}>${escapeHtml(label)}</option>`,
        )
        .join('');
    return includeEmpty === undefined
        ? items
        : `<option value=""${selected === '' ? ' selected' : ''}>${escapeHtml(includeEmpty)}</option>${items}`;
}

function renderApp(
    ctx: Ctx,
    session: NojsSession,
    options: { form: DoseFormState; error?: string; status?: number },
): Promise<Response> | Response {
    return (async () => {
        const listResult = await ctx.env.DB.prepare(
            `SELECT id, taken_date, taken_time, drug, dose, unit, route, note
             FROM nojs_doses
             WHERE user_id = ?
             ORDER BY taken_date DESC, taken_time DESC, created_at DESC
             LIMIT ?`,
        )
            .bind(session.userId, RECENT_DOSE_LIMIT)
            .all<DoseRow>();
        const countRow = await ctx.env.DB.prepare('SELECT COUNT(*) AS cnt FROM nojs_doses WHERE user_id = ?')
            .bind(session.userId)
            .first<{ cnt: number }>();
        const rows = listResult.results ?? [];
        const total = Number(countRow?.cnt ?? 0);
        const form = options.form;

        const tableRows = rows
            .map(row => {
                const when = `${escapeHtml(row.taken_date)}${
                    row.taken_time ? ` <span class="muted">${escapeHtml(row.taken_time)}</span>` : ''
                }`;
                return `<tr>
    <td class="nowrap">${when}</td>
    <td>${escapeHtml(row.drug)}</td>
    <td class="nowrap">${escapeHtml(formatDose(Number(row.dose)))} ${escapeHtml(row.unit)}</td>
    <td>${row.route ? escapeHtml(row.route) : '<span class="muted">—</span>'}</td>
    <td class="note-cell">${row.note ? escapeHtml(row.note) : '<span class="muted">—</span>'}</td>
    <td class="row-actions">
        <form method="post" action="/nojs/doses/${encodeURIComponent(row.id)}/delete" class="inline-form">
            <button type="submit" class="button small">Delete</button>
        </form>
    </td>
</tr>`;
            })
            .join('\n');

        const table =
            rows.length > 0
                ? `<div class="table-wrap">
<table class="dose-table">
    <thead>
        <tr>
            <th scope="col">Date</th>
            <th scope="col">Drug</th>
            <th scope="col">Dose</th>
            <th scope="col">Route</th>
            <th scope="col">Note</th>
            <th scope="col">Action</th>
        </tr>
    </thead>
    <tbody>
${tableRows}
    </tbody>
</table>
</div>`
                : '<p class="empty">No doses logged yet.</p>';

        const countText =
            total > rows.length
                ? `Showing the newest ${rows.length} of ${total} stored doses.`
                : `${total} ${total === 1 ? 'dose' : 'doses'} stored.`;

        const main = `<h1>Your dose logbook</h1>
${notice(
    'warning',
    'These records are stored unencrypted on the server and can be read by the site operator. Use hrt-tool if you need local encryption.',
    'Server-readable mode',
)}
${options.error ? notice('error', options.error, 'Could not complete that request') : ''}

<section class="card" id="add-dose">
    <h2>Add a dose</h2>
    <form method="post" action="/nojs/doses">
        <div class="form-grid">
            <div class="field">
                <label for="taken_date">Date</label>
                <input id="taken_date" name="taken_date" type="date" required min="1900-01-01" max="2100-12-31" value="${escapeHtml(
                    form.takenDate,
                )}">
            </div>
            <div class="field">
                <label for="taken_time">Time (optional)</label>
                <input id="taken_time" name="taken_time" type="time" value="${escapeHtml(form.takenTime)}">
            </div>
            <div class="field span-2">
                <label for="drug">Drug</label>
                <input id="drug" name="drug" type="text" required maxlength="80" value="${escapeHtml(form.drug)}" placeholder="e.g. Estradiol valerate">
            </div>
            <div class="field">
                <label for="dose">Dose</label>
                <input id="dose" name="dose" type="text" inputmode="decimal" required maxlength="12" value="${escapeHtml(
                    form.dose,
                )}" placeholder="e.g. 4">
            </div>
            <div class="field">
                <label for="unit">Unit</label>
                <select id="unit" name="unit" required>${optionList(UNITS, form.unit)}</select>
            </div>
            <div class="field span-2">
                <label for="route">Route (optional)</label>
                <select id="route" name="route">${optionList(ROUTES, form.route, 'Not specified')}</select>
            </div>
            <div class="field span-4">
                <label for="note">Note (optional)</label>
                <textarea id="note" name="note" rows="2" maxlength="500">${escapeHtml(form.note)}</textarea>
            </div>
        </div>
        <button type="submit" class="button primary">Add dose</button>
    </form>
</section>

<section class="card">
    <div class="section-head">
        <h2>Logged doses</h2>
        <span class="muted">${countText}</span>
    </div>
    ${table}
</section>

<section class="card">
    <div class="section-head">
        <h2>Export</h2>
        <a class="button" href="/nojs/export">Download JSON export</a>
    </div>
    <p class="muted">The export is a plain-text JSON copy of all your No-JS logbook entries. It is not encrypted, and it is not automatically importable into the main app or hrt-tool.</p>
</section>

<section class="card danger-zone">
    <h2>Clear logbook</h2>
    <p>This permanently deletes every dose in your No-JS logbook. Your account and any data in the main JS app are not affected.</p>
    <form method="post" action="/nojs/doses/clear">
        <div class="confirm-row">
            <label><input type="checkbox" name="confirm" value="DELETE" required> I understand that all doses in this No-JS logbook will be permanently deleted.</label>
        </div>
        <button type="submit" class="button danger">Delete all doses</button>
    </form>
</section>`;

        return htmlPage(ctx, {
            title: 'Your dose logbook',
            main,
            navUser: session.username,
            status: options.status ?? 200,
        });
    })();
}

function stepUpRequestBody(rawCode: string): { totp_code?: string; backup_code?: string } {
    if (!rawCode) return {};
    return /^\d{6}$/.test(rawCode) ? { totp_code: rawCode } : { backup_code: rawCode };
}

function passwordHashFor(hash: string | null | undefined): string {
    return hash && /^\$2[aby]\$\d{2}\$/.test(hash) ? hash : DUMMY_HASH;
}

async function verifyPassword(password: string, hash: string | null | undefined): Promise<boolean> {
    return bcrypt.compare(password, passwordHashFor(hash)).catch(() => false);
}

async function loadAccountUser(ctx: Ctx, userId: string): Promise<UserRow | null> {
    return ctx.env.DB.prepare('SELECT id, username, password_hash, totp_secret, created_at FROM users WHERE id = ?')
        .bind(userId)
        .first<UserRow>();
}

async function renderAccount(
    ctx: Ctx,
    session: NojsSession,
    options: { error?: string; success?: string; generatedCodes?: string[]; status?: number } = {},
): Promise<Response> {
    const user = await loadAccountUser(ctx, session.userId);
    if (!user) return requireLogin(ctx);
    const passkeyRow = await ctx.env.DB.prepare('SELECT COUNT(*) AS cnt FROM passkeys WHERE user_id = ?')
        .bind(user.id)
        .first<{ cnt: number }>();
    const backupRow = await ctx.env.DB.prepare(
        'SELECT COUNT(*) AS cnt FROM backup_codes WHERE user_id = ? AND used_at IS NULL',
    )
        .bind(user.id)
        .first<{ cnt: number }>();
    const passkeyCount = Number(passkeyRow?.cnt ?? 0);
    const backupCount = Number(backupRow?.cnt ?? 0);
    const hasSecondFactor = Boolean(user.totp_secret) || passkeyCount > 0 || backupCount > 0;
    const updated = ctx.url.searchParams.get('updated') === 'password';
    const successMessage =
        options.success ??
        (!options.error && updated ? 'Password updated. Other sessions have been signed out.' : undefined);
    const codeRequired = hasSecondFactor ? ' required' : '';
    const codeLabel = hasSecondFactor ? 'Authenticator or backup code' : 'Authenticator or backup code (if enabled)';
    const passkeyWarning =
        passkeyCount > 0 && backupCount === 0
            ? notice(
                  'warning',
                  'This account has a passkey but no unused backup codes. Passkey confirmation requires JavaScript; use the main app for account changes.',
              )
            : '';
    const securityText = hasSecondFactor
        ? `<p>Two-factor protection is active on this account. Enter a current 6-digit authenticator code or an unused backup code with each change below. Adding or removing authenticator apps and passkeys is only available in the main JS app.</p>
${passkeyWarning}
<p class="muted">${backupCount} unused backup code${backupCount === 1 ? '' : 's'} remaining.</p>`
        : `<p class="muted">No authenticator, passkey, or backup codes are set up, so a second-factor code is not required for changes on this page.</p>`;
    const generatedCodes = options.generatedCodes
        ? `<section class="card">
    <h2>New backup codes</h2>
    <p>Store these codes somewhere safe. They are shown only once, and each code works once.</p>
    <ol class="backup-codes">${options.generatedCodes
        .map(code => `<li><code>${escapeHtml(code)}</code></li>`)
        .join('')}</ol>
</section>`
        : '';

    const main = `<h1>Account settings</h1>
${notice(
    'warning',
    'These settings apply to your shared account. Doses in the No-JS logbook remain stored unencrypted on the server and can be read by the site operator. Use hrt-tool if you need local encryption.',
    'Server-readable mode',
)}
${successMessage ? notice('success', successMessage, options.generatedCodes ? 'Backup codes regenerated' : 'Account updated') : ''}
${options.error ? notice('error', options.error, 'Could not complete that request') : ''}
${generatedCodes}
<section class="card">
    <h2>Security status</h2>
    ${securityText}
</section>
<section class="card">
    <h2>Change password</h2>
    <p class="muted">Changing your password signs out all other sessions, including the main app and hrt-tool on other devices.</p>
    <form method="post" action="/nojs/account/password">
        <div class="form-grid">
            <div class="field span-4">
                <label for="current_password">Current password</label>
                <input id="current_password" name="current_password" type="password" required maxlength="128" autocomplete="current-password">
            </div>
            <div class="field span-2">
                <label for="new_password">New password</label>
                <input id="new_password" name="new_password" type="password" required maxlength="128" autocomplete="new-password">
            </div>
            <div class="field span-2">
                <label for="confirm_password">Confirm new password</label>
                <input id="confirm_password" name="confirm_password" type="password" required maxlength="128" autocomplete="new-password">
            </div>
            <div class="field span-4">
                <label for="password_code">${codeLabel}</label>
                <input id="password_code" name="code" type="text" maxlength="32" autocomplete="one-time-code"${codeRequired}>
            </div>
        </div>
        <button type="submit" class="button primary">Change password</button>
    </form>
</section>
<section class="card">
    <h2>Backup codes</h2>
    <p>Generate eight new single-use backup codes. This replaces every existing backup code, so old codes stop working immediately.</p>
    <form method="post" action="/nojs/account/backup-codes">
        <div class="form-grid">
            <div class="field span-2">
                <label for="backup_password">Current password</label>
                <input id="backup_password" name="password" type="password" required maxlength="128" autocomplete="current-password">
            </div>
            <div class="field span-2">
                <label for="backup_code">${codeLabel}</label>
                <input id="backup_code" name="code" type="text" maxlength="32" autocomplete="one-time-code"${codeRequired}>
            </div>
        </div>
        <button type="submit" class="button">Generate new backup codes</button>
    </form>
</section>
<section class="card danger-zone">
    <h2>Delete account</h2>
    <p>This permanently deletes your account and all server-side data: your No-JS logbook, main app cloud backups, share links, passkeys, backup codes, and sessions. Records stored only in a browser's local storage are not on the server; clear them in the main app on each device.</p>
    <form method="post" action="/nojs/account/delete">
        <div class="form-grid">
            <div class="field span-2">
                <label for="delete_password">Current password</label>
                <input id="delete_password" name="password" type="password" required maxlength="128" autocomplete="current-password">
            </div>
            <div class="field span-2">
                <label for="delete_code">${codeLabel}</label>
                <input id="delete_code" name="code" type="text" maxlength="32" autocomplete="one-time-code"${codeRequired}>
            </div>
        </div>
        <div class="confirm-row">
            <label><input type="checkbox" name="confirm" value="DELETE" required> I understand that my account and all of its server-side data will be permanently deleted.</label>
        </div>
        <button type="submit" class="button danger">Delete my account</button>
    </form>
</section>`;

    return htmlPage(ctx, {
        title: 'Account settings',
        main,
        navUser: session.username,
        status: options.status ?? 200,
    });
}

function isValidDate(value: string): boolean {
    const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(value);
    if (!match) return false;
    const year = Number(match[1]);
    const month = Number(match[2]);
    const day = Number(match[3]);
    if (year < 1900 || year > 2100) return false;
    const date = new Date(Date.UTC(year, month - 1, day));
    return date.getUTCFullYear() === year && date.getUTCMonth() === month - 1 && date.getUTCDate() === day;
}

function hasForbiddenControlChars(value: string, allowNewlines: boolean): boolean {
    for (let i = 0; i < value.length; i++) {
        const code = value.charCodeAt(i);
        if (code <= 8 || code === 11 || code === 12 || (code >= 14 && code <= 31) || code === 127) return true;
        if (!allowNewlines && (code === 9 || code === 10 || code === 13)) return true;
    }
    return false;
}

type DoseValidation =
    | {
          ok: true;
          value: {
              takenDate: string;
              takenTime: string;
              drug: string;
              dose: number;
              unit: string;
              route: string;
              note: string;
          };
      }
    | { ok: false; error: string };

function validateDoseForm(raw: DoseFormState): DoseValidation {
    const takenDate = raw.takenDate.trim();
    const takenTime = raw.takenTime.trim();
    const drug = raw.drug.trim();
    const doseText = raw.dose.trim();
    const unit = raw.unit.trim();
    const route = raw.route.trim();
    const note = raw.note.trim();

    if (!drug) return { ok: false, error: 'Drug is required.' };
    if (drug.length > 80) return { ok: false, error: 'Drug must be at most 80 characters.' };
    if (hasForbiddenControlChars(drug, false)) return { ok: false, error: 'Drug contains invalid characters.' };

    if (!/^\d{1,6}(\.\d{1,3})?$/.test(doseText)) {
        return { ok: false, error: 'Dose must be a number greater than 0 with at most 3 decimal places.' };
    }
    const dose = Number(doseText);
    if (!Number.isFinite(dose) || dose <= 0 || dose > MAX_DOSE) {
        return { ok: false, error: `Dose must be greater than 0 and at most ${MAX_DOSE}.` };
    }

    if (!isValidDate(takenDate)) return { ok: false, error: 'Enter a valid date.' };
    if (takenTime && !/^([01]\d|2[0-3]):[0-5]\d$/.test(takenTime)) {
        return { ok: false, error: 'Enter a valid time (HH:MM).' };
    }
    if (!UNITS.some(([value]) => value === unit)) return { ok: false, error: 'Choose a valid unit.' };
    if (route && !ROUTES.some(([value]) => value === route)) {
        return { ok: false, error: 'Choose a valid route.' };
    }
    if (note.length > 500) return { ok: false, error: 'Note must be at most 500 characters.' };
    if (hasForbiddenControlChars(note, true)) return { ok: false, error: 'Note contains invalid characters.' };

    return {
        ok: true,
        value: { takenDate, takenTime, drug, dose, unit, route, note },
    };
}

async function handleRegisterPost(ctx: Ctx): Promise<Response> {
    if (!isSameOriginPost(ctx)) return forbidden(ctx);
    // Deployments without a client address (I2P, Tor, proxies that strip
    // forwarding headers) must not funnel every visitor into one 'unknown'
    // bucket sized for a single client. Use a looser shared fallback there.
    const ip = getClientIP(ctx.request, ctx.env);
    const registerKey = ip ? `nojs-register-ip:${ip}` : 'nojs-register-shared';
    const registerLimit = ip ? 10 : 30;
    if (!(await checkRateLimit(ctx.env, registerKey, registerLimit))) {
        return rateLimited(ctx, 'Too many registration attempts. Please wait a minute and try again.');
    }

    const parsed = await readForm(ctx.request);
    if (!parsed.ok) {
        return renderRegister(ctx, {
            error: parsed.tooLarge ? 'That submission is too large.' : 'Could not read the form submission.',
            status: parsed.tooLarge ? 413 : 400,
        });
    }

    const username = (parsed.params.get('username') ?? '').trim();
    const password = parsed.params.get('password') ?? '';
    const confirm = parsed.params.get('confirm') ?? '';

    if (!validateUsername(username)) {
        return renderRegister(ctx, { username, error: 'Invalid username format.', status: 400 });
    }
    if (reservedForAdmin(ctx.env, username)) {
        return renderRegister(ctx, { username, error: 'Username already taken.', status: 409 });
    }
    const passwordCheck = validatePassword(password);
    if (!passwordCheck.valid) {
        return renderRegister(ctx, {
            username,
            error: passwordCheck.error ?? 'Password is not valid.',
            status: 400,
        });
    }
    if (password !== confirm) {
        return renderRegister(ctx, { username, error: 'Passwords do not match.', status: 400 });
    }

    const hashedPassword = await bcrypt.hash(password, 10);
    const userId = crypto.randomUUID();
    const inserted = await ctx.env.DB.prepare(
        `INSERT INTO users (id, username, password_hash)
         SELECT ?, ?, ?
         WHERE NOT EXISTS (SELECT 1 FROM users WHERE lower(username) = lower(?))`,
    )
        .bind(userId, username, hashedPassword, username)
        .run();
    if (Number(inserted.meta?.changes ?? 0) === 0) {
        return renderRegister(ctx, { username, error: 'Username already taken.', status: 409 });
    }

    await clearLoginMisses(ctx.env, username.toLowerCase());
    const cookie = await issueSessionCookie(ctx, userId, username);
    return redirect(ctx, '/nojs/app', { 'Set-Cookie': cookie });
}

async function handleLoginPost(ctx: Ctx): Promise<Response> {
    if (!isSameOriginPost(ctx)) return forbidden(ctx);
    const parsed = await readForm(ctx.request);
    if (!parsed.ok) {
        return renderLogin(ctx, {
            error: parsed.tooLarge ? 'That submission is too large.' : 'Could not read the form submission.',
            status: parsed.tooLarge ? 413 : 400,
        });
    }

    const username = (parsed.params.get('username') ?? '').trim();
    const password = parsed.params.get('password') ?? '';
    const rawCode = (parsed.params.get('code') ?? '').trim();
    if (!username || !password) {
        return renderLogin(ctx, { username, error: 'Enter your username and password.', status: 400 });
    }

    // Without a client address every visitor shares one bucket, so only the
    // per-account throttle and persistent lockout apply there. With an
    // address, use a per-IP limit that still tolerates shared NATs/exit nodes.
    const loginIp = getClientIP(ctx.request, ctx.env);
    if (loginIp && !(await checkRateLimit(ctx.env, `nojs-login-ip:${loginIp}`, 30))) {
        return rateLimited(ctx, 'Too many sign-in attempts. Please wait a minute and try again.');
    }
    const account = username.toLowerCase();
    if (!(await checkRateLimit(ctx.env, `login-user:${account}`, 10))) {
        return rateLimited(ctx, 'Too many sign-in attempts from this account. Please wait a minute and try again.');
    }

    const now = Math.floor(Date.now() / 1000);
    const backoff = await getBackoff(ctx.env, account);
    if (backoff?.locked_until && backoff.locked_until > now) {
        const remaining = backoff.locked_until - now;
        return rateLimited(
            ctx,
            `Too many failed sign-in attempts. Try again in ${Math.ceil(remaining / 60)} minute(s).`,
            remaining,
        );
    }

    const user = await ctx.env.DB.prepare(
        'SELECT id, username, password_hash, totp_secret FROM users WHERE username = ?',
    )
        .bind(username)
        .first<UserRow>();
    const storedHash =
        user?.password_hash && /^\$2[aby]\$\d{2}\$/.test(user.password_hash) ? user.password_hash : DUMMY_HASH;
    const passwordOk = await bcrypt.compare(password, storedHash).catch(() => false);

    if (!user || !passwordOk) {
        await recordLoginMiss(ctx.env, account, now);
        return renderLogin(ctx, { username, error: 'Invalid username or password.', status: 401 });
    }

    if (await isMemorialAccount(ctx.env, user.id)) {
        return renderErrorPage(ctx, 403, 'Account unavailable', MEMORIAL_MESSAGE);
    }

    if (user.totp_secret) {
        if (!rawCode) {
            return renderLogin(ctx, { username, needs2FA: 'totp', status: 401 });
        }
        const totpOk = await consumeTOTP(ctx.env, user.id, user.totp_secret, rawCode);
        const codeOk = totpOk || (await verifyAndConsumeBackupCode(ctx.env, user.id, rawCode, ctx.jwtSecret));
        if (!codeOk) {
            await recordLoginMiss(ctx.env, account, now);
            return renderLogin(ctx, {
                username,
                needs2FA: 'totp',
                error: 'Invalid or expired code. Try again.',
                status: 401,
            });
        }
    } else {
        const passkeyCount = await ctx.env.DB.prepare('SELECT COUNT(*) AS cnt FROM passkeys WHERE user_id = ?')
            .bind(user.id)
            .first<{ cnt: number }>();
        if (Number(passkeyCount?.cnt ?? 0) > 0) {
            if (!rawCode) {
                return renderLogin(ctx, { username, needs2FA: 'backup', status: 401 });
            }
            const codeOk = await verifyAndConsumeBackupCode(ctx.env, user.id, rawCode, ctx.jwtSecret);
            if (!codeOk) {
                await recordLoginMiss(ctx.env, account, now);
                return renderLogin(ctx, {
                    username,
                    needs2FA: 'backup',
                    error: 'Invalid or already used backup code. Try again.',
                    status: 401,
                });
            }
        }
    }

    await clearLoginMisses(ctx.env, account);
    const cookie = await issueSessionCookie(ctx, user.id, user.username);
    return redirect(ctx, '/nojs/app', { 'Set-Cookie': cookie });
}

async function handleLogoutPost(ctx: Ctx): Promise<Response> {
    if (!isSameOriginPost(ctx)) return forbidden(ctx);
    const session = await loadSession(ctx);
    if (session) {
        await ctx.env.DB.prepare('DELETE FROM sessions WHERE id = ?').bind(session.sid).run();
    }
    return redirect(ctx, '/nojs', { 'Set-Cookie': clearSessionCookie(ctx.url) });
}

async function handleAccountGet(ctx: Ctx): Promise<Response> {
    const session = await loadSession(ctx);
    if (!session) return requireLogin(ctx);
    return renderAccount(ctx, session);
}

async function handlePasswordChangePost(ctx: Ctx): Promise<Response> {
    if (!isSameOriginPost(ctx)) return forbidden(ctx);
    const session = await loadSession(ctx);
    if (!session) return requireLogin(ctx);
    if (!(await passwordCheckAllowed(ctx.env, session.userId))) {
        return rateLimited(ctx, 'Too many password checks. Please wait a minute and try again.');
    }
    const parsed = await readForm(ctx.request);
    if (!parsed.ok) {
        return renderAccount(ctx, session, {
            error: parsed.tooLarge ? 'That submission is too large.' : 'Could not read the form submission.',
            status: parsed.tooLarge ? 413 : 400,
        });
    }
    const user = await loadAccountUser(ctx, session.userId);
    if (!user) return requireLogin(ctx);

    const currentPassword = parsed.params.get('current_password') ?? '';
    const newPassword = parsed.params.get('new_password') ?? '';
    const confirmPassword = parsed.params.get('confirm_password') ?? '';
    const rawCode = (parsed.params.get('code') ?? '').trim();

    if (!(await verifyPassword(currentPassword, user.password_hash))) {
        return renderAccount(ctx, session, { error: 'Current password is incorrect.', status: 401 });
    }
    const passVal = validatePassword(newPassword);
    if (!passVal.valid) {
        return renderAccount(ctx, session, {
            error: passVal.error ?? 'Choose a stronger new password.',
            status: 400,
        });
    }
    if (newPassword !== confirmPassword) {
        return renderAccount(ctx, session, { error: 'New passwords do not match.', status: 400 });
    }
    const stepUp = await checkStepUp(ctx.env, user.id, ctx.jwtSecret, stepUpRequestBody(rawCode));
    if (stepUp === 'required') {
        return renderAccount(ctx, session, {
            error: 'Enter your authenticator code or a backup code to continue.',
            status: 403,
        });
    }
    if (stepUp === 'invalid') {
        return renderAccount(ctx, session, {
            error: 'Invalid or already-used second-factor code.',
            status: 401,
        });
    }

    const hashed = await bcrypt.hash(newPassword, 10);
    await ctx.env.DB.prepare('UPDATE users SET password_hash = ? WHERE id = ?').bind(hashed, user.id).run();
    await ctx.env.DB.prepare('DELETE FROM sessions WHERE user_id = ? AND id != ?').bind(user.id, session.sid).run();
    return redirect(ctx, '/nojs/account?updated=password');
}

async function handleBackupCodesPost(ctx: Ctx): Promise<Response> {
    if (!isSameOriginPost(ctx)) return forbidden(ctx);
    const session = await loadSession(ctx);
    if (!session) return requireLogin(ctx);
    if (!(await passwordCheckAllowed(ctx.env, session.userId))) {
        return rateLimited(ctx, 'Too many password checks. Please wait a minute and try again.');
    }
    const parsed = await readForm(ctx.request);
    if (!parsed.ok) {
        return renderAccount(ctx, session, {
            error: parsed.tooLarge ? 'That submission is too large.' : 'Could not read the form submission.',
            status: parsed.tooLarge ? 413 : 400,
        });
    }
    const user = await loadAccountUser(ctx, session.userId);
    if (!user) return requireLogin(ctx);

    const password = parsed.params.get('password') ?? '';
    const rawCode = (parsed.params.get('code') ?? '').trim();
    if (!(await verifyPassword(password, user.password_hash))) {
        return renderAccount(ctx, session, { error: 'Current password is incorrect.', status: 401 });
    }
    const stepUp = await checkStepUp(ctx.env, user.id, ctx.jwtSecret, stepUpRequestBody(rawCode));
    if (stepUp === 'required') {
        return renderAccount(ctx, session, {
            error: 'Enter your authenticator code or a backup code to continue.',
            status: 403,
        });
    }
    if (stepUp === 'invalid') {
        return renderAccount(ctx, session, {
            error: 'Invalid or already-used second-factor code.',
            status: 401,
        });
    }

    const codes = await generateAndStoreBackupCodes(ctx.env, user.id, ctx.jwtSecret);
    return renderAccount(ctx, session, {
        success:
            'New backup codes generated. Store them now; they will not be shown again. All previous backup codes no longer work.',
        generatedCodes: codes,
    });
}

async function handleAccountDeletePost(ctx: Ctx): Promise<Response> {
    if (!isSameOriginPost(ctx)) return forbidden(ctx);
    const session = await loadSession(ctx);
    if (!session) return requireLogin(ctx);
    if (!(await passwordCheckAllowed(ctx.env, session.userId))) {
        return rateLimited(ctx, 'Too many password checks. Please wait a minute and try again.');
    }
    const parsed = await readForm(ctx.request);
    if (!parsed.ok) {
        return renderAccount(ctx, session, {
            error: parsed.tooLarge ? 'That submission is too large.' : 'Could not read the form submission.',
            status: parsed.tooLarge ? 413 : 400,
        });
    }
    const user = await loadAccountUser(ctx, session.userId);
    if (!user) return requireLogin(ctx);

    const password = parsed.params.get('password') ?? '';
    const rawCode = (parsed.params.get('code') ?? '').trim();
    if (parsed.params.get('confirm') !== 'DELETE') {
        return renderAccount(ctx, session, {
            error: 'Tick the confirmation box to delete your account.',
            status: 400,
        });
    }
    if (!(await verifyPassword(password, user.password_hash))) {
        return renderAccount(ctx, session, { error: 'Current password is incorrect.', status: 401 });
    }
    const stepUp = await checkStepUp(ctx.env, user.id, ctx.jwtSecret, stepUpRequestBody(rawCode));
    if (stepUp === 'required') {
        return renderAccount(ctx, session, {
            error: 'Enter your authenticator code or a backup code to continue.',
            status: 403,
        });
    }
    if (stepUp === 'invalid') {
        return renderAccount(ctx, session, {
            error: 'Invalid or already-used second-factor code.',
            status: 401,
        });
    }

    await deleteOwnAccount(ctx.env, user.id, user.username, user.created_at ?? null);
    return redirect(ctx, '/nojs?deleted=1', { 'Set-Cookie': clearSessionCookie(ctx.url) });
}

async function handleAppGet(ctx: Ctx): Promise<Response> {
    const session = await loadSession(ctx);
    if (!session) return requireLogin(ctx);
    return renderApp(ctx, session, { form: emptyDoseForm() });
}

async function handleDoseAdd(ctx: Ctx): Promise<Response> {
    if (!isSameOriginPost(ctx)) return forbidden(ctx);
    const session = await loadSession(ctx);
    if (!session) return requireLogin(ctx);
    if (!(await checkRateLimit(ctx.env, `nojs-write:${session.userId}`, 60))) {
        return rateLimited(ctx, 'Too many changes. Please wait a minute and try again.');
    }

    const parsed = await readForm(ctx.request);
    if (!parsed.ok) {
        return renderApp(ctx, session, {
            form: emptyDoseForm(),
            error: parsed.tooLarge ? 'That submission is too large.' : 'Could not read the form submission.',
            status: parsed.tooLarge ? 413 : 400,
        });
    }

    const params = parsed.params;
    const form: DoseFormState = {
        takenDate: (params.get('taken_date') ?? '').trim(),
        takenTime: (params.get('taken_time') ?? '').trim(),
        drug: (params.get('drug') ?? '').trim(),
        dose: (params.get('dose') ?? '').trim(),
        unit: (params.get('unit') ?? '').trim(),
        route: (params.get('route') ?? '').trim(),
        note: (params.get('note') ?? '').trim(),
    };
    const validation = validateDoseForm(form);
    if (!validation.ok) {
        return renderApp(ctx, session, { form, error: validation.error, status: 400 });
    }

    const value = validation.value;
    await ctx.env.DB.prepare(
        `INSERT INTO nojs_doses (id, user_id, taken_date, taken_time, drug, dose, unit, route, note, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
        .bind(
            crypto.randomUUID(),
            session.userId,
            value.takenDate,
            value.takenTime,
            value.drug,
            value.dose,
            value.unit,
            value.route,
            value.note,
            Math.floor(Date.now() / 1000),
        )
        .run();
    return redirect(ctx, '/nojs/app');
}

async function handleDoseDelete(ctx: Ctx, rawId: string): Promise<Response> {
    if (!isSameOriginPost(ctx)) return forbidden(ctx);
    const session = await loadSession(ctx);
    if (!session) return requireLogin(ctx);
    if (!(await checkRateLimit(ctx.env, `nojs-write:${session.userId}`, 60))) {
        return rateLimited(ctx, 'Too many changes. Please wait a minute and try again.');
    }

    let id: string;
    try {
        id = decodeURIComponent(rawId);
    } catch {
        return notFound(ctx, session.username);
    }
    if (!id || id.length > 100) return notFound(ctx, session.username);

    const result = await ctx.env.DB.prepare('DELETE FROM nojs_doses WHERE id = ? AND user_id = ?')
        .bind(id, session.userId)
        .run();
    if (Number(result.meta?.changes ?? 0) === 0) {
        return htmlPage(ctx, {
            title: 'Dose not found',
            navUser: session.username,
            status: 404,
            main: `<h1>Dose not found</h1>
<p>That dose does not exist in your No-JS logbook.</p>
<p><a href="/nojs/app">Back to your logbook</a></p>`,
        });
    }
    return redirect(ctx, '/nojs/app');
}

async function handleDoseClear(ctx: Ctx): Promise<Response> {
    if (!isSameOriginPost(ctx)) return forbidden(ctx);
    const session = await loadSession(ctx);
    if (!session) return requireLogin(ctx);
    if (!(await checkRateLimit(ctx.env, `nojs-write:${session.userId}`, 60))) {
        return rateLimited(ctx, 'Too many changes. Please wait a minute and try again.');
    }

    const parsed = await readForm(ctx.request);
    if (!parsed.ok) {
        return renderApp(ctx, session, {
            form: emptyDoseForm(),
            error: parsed.tooLarge ? 'That submission is too large.' : 'Could not read the form submission.',
            status: parsed.tooLarge ? 413 : 400,
        });
    }
    if (parsed.params.get('confirm') !== 'DELETE') {
        return renderApp(ctx, session, {
            form: emptyDoseForm(),
            error: 'Tick the confirmation box to clear all doses.',
            status: 400,
        });
    }

    await ctx.env.DB.prepare('DELETE FROM nojs_doses WHERE user_id = ?').bind(session.userId).run();
    return redirect(ctx, '/nojs/app');
}

async function handleExport(ctx: Ctx): Promise<Response> {
    const session = await loadSession(ctx);
    if (!session) return requireLogin(ctx);

    const result = await ctx.env.DB.prepare(
        `SELECT id, taken_date, taken_time, drug, dose, unit, route, note
         FROM nojs_doses
         WHERE user_id = ?
         ORDER BY taken_date ASC, taken_time ASC, created_at ASC`,
    )
        .bind(session.userId)
        .all<DoseRow>();
    const rows = result.results ?? [];
    const payload = {
        format: 'hrt-nojs-log',
        version: 1,
        exported_at: new Date().toISOString(),
        notice: 'Server-readable No-JS logbook export. This file is not encrypted and contains health data. It is a plain archive, not an automatic import format.',
        account: { username: session.username },
        doses: rows.map(row => ({
            taken_date: row.taken_date,
            taken_time: row.taken_time,
            drug: row.drug,
            dose: Number(row.dose),
            unit: row.unit,
            route: row.route,
            note: row.note,
        })),
    };
    const body = JSON.stringify(payload, null, 2);
    const responseBody = ctx.request.method === 'HEAD' ? null : body;
    return secureResponse(
        ctx,
        new Response(responseBody, {
            status: 200,
            headers: {
                'Content-Type': 'application/json; charset=utf-8',
                'Content-Disposition': 'attachment; filename="hrt-nojs-export.json"',
            },
        }),
        { cache: 'no-store', noindex: true },
    );
}

function handleStyleSheet(ctx: Ctx): Response {
    const responseBody = ctx.request.method === 'HEAD' ? null : NOJS_CSS;
    return secureResponse(
        ctx,
        new Response(responseBody, {
            status: 200,
            headers: { 'Content-Type': 'text/css; charset=utf-8' },
        }),
        { cache: 'public, max-age=300', noindex: false },
    );
}

export async function handleNojsRequest(
    request: Request,
    env: Env,
    url: URL,
    jwtSecret: string,
    withSecurityHeaders: WithSecurityHeaders,
): Promise<Response> {
    const ctx: Ctx = { request, env, url, jwtSecret, withSecurityHeaders };
    const path = url.pathname;
    const method = request.method;
    const isRead = method === 'GET' || method === 'HEAD';

    try {
        if (path === '/nojs/style.css') {
            return isRead ? handleStyleSheet(ctx) : methodNotAllowed(ctx, 'GET, HEAD');
        }
        if (path === '/nojs' || path === '/nojs/') {
            return isRead ? renderLanding(ctx) : methodNotAllowed(ctx, 'GET, HEAD');
        }
        if (path === '/nojs/register') {
            if (isRead) return renderRegister(ctx);
            if (method === 'POST') return await handleRegisterPost(ctx);
            return methodNotAllowed(ctx, 'GET, HEAD, POST');
        }
        if (path === '/nojs/login') {
            if (isRead) return renderLogin(ctx);
            if (method === 'POST') return await handleLoginPost(ctx);
            return methodNotAllowed(ctx, 'GET, HEAD, POST');
        }
        if (path === '/nojs/logout') {
            if (method === 'POST') return await handleLogoutPost(ctx);
            return methodNotAllowed(ctx, 'POST');
        }
        if (path === '/nojs/app') {
            return isRead ? await handleAppGet(ctx) : methodNotAllowed(ctx, 'GET, HEAD');
        }
        if (path === '/nojs/account') {
            return isRead ? await handleAccountGet(ctx) : methodNotAllowed(ctx, 'GET, HEAD');
        }
        if (path === '/nojs/account/password') {
            if (method === 'POST') return await handlePasswordChangePost(ctx);
            return methodNotAllowed(ctx, 'POST');
        }
        if (path === '/nojs/account/backup-codes') {
            if (method === 'POST') return await handleBackupCodesPost(ctx);
            return methodNotAllowed(ctx, 'POST');
        }
        if (path === '/nojs/account/delete') {
            if (method === 'POST') return await handleAccountDeletePost(ctx);
            return methodNotAllowed(ctx, 'POST');
        }
        if (path === '/nojs/export') {
            return isRead ? await handleExport(ctx) : methodNotAllowed(ctx, 'GET, HEAD');
        }
        if (path === '/nojs/doses') {
            if (method === 'POST') return await handleDoseAdd(ctx);
            return methodNotAllowed(ctx, 'POST');
        }
        if (path === '/nojs/doses/clear') {
            if (method === 'POST') return await handleDoseClear(ctx);
            return methodNotAllowed(ctx, 'POST');
        }
        const deleteMatch = /^\/nojs\/doses\/([^/]+)\/delete$/.exec(path);
        if (deleteMatch) {
            if (method === 'POST') return await handleDoseDelete(ctx, deleteMatch[1]);
            return methodNotAllowed(ctx, 'POST');
        }
        return notFound(ctx);
    } catch (error) {
        console.error('No-JS request failed:', error);
        return renderErrorPage(
            ctx,
            500,
            'Something went wrong',
            'The request could not be completed. Please try again.',
        );
    }
}

export function nojsServiceUnavailable(withSecurityHeaders: WithSecurityHeaders): Response {
    const document = layout(
        'Temporarily unavailable',
        `<h1>Temporarily unavailable</h1>
<p>The No-JavaScript logbook is not configured correctly right now. Please try again later.</p>
<p><a href="/">Go to the main page</a></p>`,
    );
    const secured = withSecurityHeaders(
        new Response(document, { status: 503, headers: { 'Content-Type': 'text/html; charset=utf-8' } }),
    );
    secured.headers.set('Content-Security-Policy', NOJS_CSP);
    secured.headers.set('Referrer-Policy', 'same-origin');
    secured.headers.set('Cache-Control', 'no-store');
    secured.headers.set('X-Robots-Tag', 'noindex, nofollow, noarchive');
    return secured;
}
