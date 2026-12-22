import bcrypt from 'bcryptjs';
import { beforeAll, beforeEach, describe, expect, it } from 'vitest';
import worker, { type Env } from '../src/server/worker';
import { generateAndStoreBackupCodes, generateTOTPSecret, hotp } from '../src/server/totp';
import { d1, hasSqlite, migratedDatabase, type SqliteDatabase } from './sqliteD1';

const JWT_SECRET = 'K7fQ2vRm9pLxT4wYzA6bC1dE8fG3hJ5n';
const ORIGIN = 'https://example.com';
const PASSWORD = 'Str0ng-Passw0rd!2026';
const NOJS_CSP =
    "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'self'";
const ctx = { waitUntil: () => {}, passThroughOnException: () => {} } as unknown as Parameters<typeof worker.fetch>[2];

let db: SqliteDatabase;
let env: Env;
let passwordHash: string;

beforeAll(async () => {
    passwordHash = await bcrypt.hash(PASSWORD, 10);
});

beforeEach(() => {
    db = migratedDatabase();
    seedUser('user-1', 'Alice');
    env = {
        DB: d1(db),
        JWT_SECRET,
        AVATAR_BUCKET: { get: async () => null, delete: async () => {} },
    } as unknown as Env;
});

function seedUser(id: string, username: string, hash = passwordHash) {
    db.prepare('INSERT INTO users (id, username, password_hash, created_at) VALUES (?, ?, ?, ?)').run(
        id,
        username,
        hash,
        1_700_000_000,
    );
}

function seedDose(
    id: string,
    userId: string,
    values: {
        date?: string;
        time?: string;
        drug?: string;
        dose?: number;
        unit?: string;
        route?: string;
        note?: string;
    } = {},
) {
    db.prepare(
        `INSERT INTO nojs_doses (id, user_id, taken_date, taken_time, drug, dose, unit, route, note, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
        id,
        userId,
        values.date ?? '2026-01-02',
        values.time ?? '09:30',
        values.drug ?? 'Estradiol',
        values.dose ?? 4,
        values.unit ?? 'mg',
        values.route ?? 'injection',
        values.note ?? '',
        1_700_000_000,
    );
}

function request(path: string, init: RequestInit = {}) {
    return worker.fetch(new Request(`${ORIGIN}${path}`, init), env, ctx);
}

function postForm(path: string, fields: Record<string, string>, headers: Record<string, string> = {}) {
    return request(path, {
        method: 'POST',
        headers: {
            'Content-Type': 'application/x-www-form-urlencoded',
            Origin: ORIGIN,
            'Sec-Fetch-Site': 'same-origin',
            ...headers,
        },
        body: new URLSearchParams(fields).toString(),
    });
}

function sessionCookie(response: Response): string {
    const setCookie = response.headers.get('set-cookie') ?? '';
    expect(setCookie).toContain('hrt_nojs_session=');
    return setCookie.split(';')[0];
}

async function login(username = 'Alice', password = PASSWORD) {
    const response = await postForm('/nojs/login', { username, password });
    expect(response.status).toBe(303);
    expect(response.headers.get('location')).toBe('/nojs/app');
    return sessionCookie(response);
}

function doseCount(userId = 'user-1'): number {
    return Number(
        (db.prepare('SELECT COUNT(*) AS cnt FROM nojs_doses WHERE user_id = ?').get(userId) as { cnt: number }).cnt,
    );
}

describe.skipIf(!hasSqlite)('No-JS server-readable logbook', () => {
    it('serves the landing page and stylesheet with a strict no-script CSP and privacy warning', async () => {
        const landing = await request('/nojs');
        const html = await landing.text();

        expect(landing.status).toBe(200);
        expect(html).toContain('HRT logbook without JavaScript');
        expect(html).toContain('Privacy warning: this mode is server-readable.');
        expect(html).toContain('unencrypted');
        expect(html).toContain('Tor hides your network location; it does not hide your records');
        expect(html).toContain('href="/nojs/login"');
        expect(html).toContain('href="/nojs/register"');
        expect(html).not.toContain('<script');
        expect(html).not.toContain('onclick=');
        expect(html).not.toContain('style="');

        const csp = landing.headers.get('content-security-policy');
        expect(csp).toBe(NOJS_CSP);
        expect(csp).not.toContain('unsafe-inline');
        expect(csp).not.toContain('script-src');
        expect(landing.headers.get('x-content-type-options')).toBe('nosniff');
        expect(landing.headers.get('referrer-policy')).toBe('same-origin');
        expect(landing.headers.get('x-frame-options')).toBe('SAMEORIGIN');
        expect(landing.headers.get('cache-control')).toBe('public, max-age=60');
        expect(landing.headers.get('x-robots-tag')).toBeNull();

        const css = await request('/nojs/style.css');
        const cssText = await css.text();
        expect(css.status).toBe(200);
        expect(css.headers.get('content-type')).toContain('text/css');
        expect(css.headers.get('content-security-policy')).toBe(NOJS_CSP);
        expect(cssText).toContain('prefers-color-scheme');
        expect(cssText).not.toContain('<script');

        const head = await request('/nojs', { method: 'HEAD' });
        expect(head.status).toBe(200);
        expect(await head.text()).toBe('');
        expect(head.headers.get('content-security-policy')).toBe(NOJS_CSP);

        const missing = await request('/nojs/not-a-route');
        expect(missing.status).toBe(404);
        expect(missing.headers.get('x-robots-tag')).toContain('noindex');
        expect(missing.headers.get('content-security-policy')).toBe(NOJS_CSP);

        const wrongMethod = await request('/nojs', { method: 'POST', headers: { Origin: ORIGIN } });
        expect(wrongMethod.status).toBe(405);
        expect(wrongMethod.headers.get('allow')).toBe('GET, HEAD');
    });

    it('returns a safe 503 page when JWT configuration is invalid', async () => {
        const brokenEnv = { ...env, JWT_SECRET: 'too-short' } as Env;
        const response = await worker.fetch(new Request(`${ORIGIN}/nojs`), brokenEnv, ctx);
        const html = await response.text();

        expect(response.status).toBe(503);
        expect(html).toContain('Temporarily unavailable');
        expect(html).not.toContain('too-short');
        expect(response.headers.get('content-security-policy')).toBe(NOJS_CSP);
        expect(response.headers.get('cache-control')).toBe('no-store');
    });

    it('registers a user, hashes the password, and issues a session cookie scoped to /nojs', async () => {
        const response = await postForm('/nojs/register', {
            username: 'NewUser',
            password: PASSWORD,
            confirm: PASSWORD,
        });

        expect(response.status).toBe(303);
        expect(response.headers.get('location')).toBe('/nojs/app');
        const setCookie = response.headers.get('set-cookie') ?? '';
        expect(setCookie).toMatch(/hrt_nojs_session=/);
        expect(setCookie).toMatch(/HttpOnly/i);
        expect(setCookie).toMatch(/SameSite=Strict/i);
        expect(setCookie).toContain('Path=/nojs');
        expect(setCookie).toMatch(/Secure/i);
        expect(setCookie).toContain('Max-Age=604800');

        const user = db.prepare('SELECT id, username, password_hash FROM users WHERE username = ?').get('NewUser') as {
            id: string;
            username: string;
            password_hash: string;
        };
        expect(user.username).toBe('NewUser');
        expect(user.password_hash).not.toContain(PASSWORD);
        expect(user.password_hash).toMatch(/^\$2[aby]\$/);

        const cookie = sessionCookie(response);
        const app = await request('/nojs/app', { headers: { Cookie: cookie } });
        const appHtml = await app.text();
        expect(app.status).toBe(200);
        expect(appHtml).toContain('Your dose logbook');
        expect(appHtml).toContain('NewUser');
        expect(appHtml).toContain('These records are stored unencrypted on the server');
        expect(appHtml).not.toContain('<script');
        expect(app.headers.get('cache-control')).toBe('no-store');
        expect(app.headers.get('x-robots-tag')).toBe('noindex, nofollow, noarchive');
        expect(app.headers.get('content-security-policy')).toBe(NOJS_CSP);

        // The no-JS cookie is a JWT with purpose=nojs and must not be accepted as an API Bearer token.
        const token = cookie.slice('hrt_nojs_session='.length);
        const api = await request('/api/user/me', { headers: { Authorization: `Bearer ${token}` } });
        expect(api.status).toBe(401);
    });

    it('uses Secure-less cookies over plain HTTP and redirects unauthenticated app visits to login', async () => {
        const plainEnv = { ...env } as Env;
        const reg = await worker.fetch(
            new Request('http://example.com/nojs/register', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/x-www-form-urlencoded',
                    Origin: 'http://example.com',
                    'Sec-Fetch-Site': 'same-origin',
                },
                body: new URLSearchParams({ username: 'PlainUser', password: PASSWORD, confirm: PASSWORD }).toString(),
            }),
            plainEnv,
            ctx,
        );
        expect(reg.status).toBe(303);
        expect(reg.headers.get('set-cookie')).not.toMatch(/;\s*Secure/i);

        const app = await request('/nojs/app');
        expect(app.status).toBe(303);
        expect(app.headers.get('location')).toBe('/nojs/login');
        expect(app.headers.get('set-cookie')).toContain('Max-Age=0');
        expect(app.headers.get('cache-control')).toBe('no-store');
    });

    it('rejects duplicate usernames case-insensitively and invalid registration input', async () => {
        const duplicate = await postForm('/nojs/register', {
            username: 'alice',
            password: PASSWORD,
            confirm: PASSWORD,
        });
        expect(duplicate.status).toBe(409);
        expect(await duplicate.text()).toContain('already taken');
        expect(Number((db.prepare('SELECT COUNT(*) AS cnt FROM users').get() as { cnt: number }).cnt)).toBe(1);

        const mismatch = await postForm('/nojs/register', {
            username: 'Bob',
            password: PASSWORD,
            confirm: 'Different-Password-9!',
        });
        expect(mismatch.status).toBe(400);
        expect(await mismatch.text()).toContain('Passwords do not match.');

        const weak = await postForm('/nojs/register', {
            username: 'Bob',
            password: 'short',
            confirm: 'short',
        });
        expect(weak.status).toBe(400);

        const badName = await postForm('/nojs/register', {
            username: 'bad name!',
            password: PASSWORD,
            confirm: PASSWORD,
        });
        expect(badName.status).toBe(400);

        expect(Number((db.prepare('SELECT COUNT(*) AS cnt FROM users').get() as { cnt: number }).cnt)).toBe(1);
    });

    it('blocks cross-origin form POSTs (Origin and Sec-Fetch-Site checks)', async () => {
        const crossOrigin = await postForm(
            '/nojs/register',
            { username: 'Mallory', password: PASSWORD, confirm: PASSWORD },
            { Origin: 'https://evil.example' },
        );
        expect(crossOrigin.status).toBe(403);
        expect(crossOrigin.headers.get('content-security-policy')).toBe(NOJS_CSP);

        const crossSite = await postForm(
            '/nojs/register',
            { username: 'Mallory', password: PASSWORD, confirm: PASSWORD },
            { 'Sec-Fetch-Site': 'cross-site' },
        );
        expect(crossSite.status).toBe(403);

        const nullOrigin = await postForm(
            '/nojs/register',
            { username: 'Mallory', password: PASSWORD, confirm: PASSWORD },
            { Origin: 'null', 'Sec-Fetch-Site': 'same-origin' },
        );
        expect(nullOrigin.status).toBe(303);
        expect(Number((db.prepare('SELECT COUNT(*) AS cnt FROM users').get() as { cnt: number }).cnt)).toBe(2);

        const opaqueCrossSite = await postForm(
            '/nojs/register',
            { username: 'Eve', password: PASSWORD, confirm: PASSWORD },
            { Origin: 'null', 'Sec-Fetch-Site': 'cross-site' },
        );
        expect(opaqueCrossSite.status).toBe(403);
        const opaqueUnknown = await postForm(
            '/nojs/register',
            { username: 'Eve', password: PASSWORD, confirm: PASSWORD },
            { Origin: 'null', 'Sec-Fetch-Site': '' },
        );
        expect(opaqueUnknown.status).toBe(403);
        expect(Number((db.prepare('SELECT COUNT(*) AS cnt FROM users').get() as { cnt: number }).cnt)).toBe(2);

        const cookie = await login();
        const crossLogout = await postForm('/nojs/logout', {}, { Origin: 'https://evil.example' });
        expect(crossLogout.status).toBe(403);
        const stillSignedIn = await request('/nojs/app', { headers: { Cookie: cookie } });
        expect(stillSignedIn.status).toBe(200);
    });

    it('signs in with a valid password, rejects a wrong one, and rejects tampered cookies', async () => {
        const wrong = await postForm('/nojs/login', { username: 'Alice', password: 'Wrong-Password-1!' });
        expect(wrong.status).toBe(401);
        expect(wrong.headers.get('set-cookie')).toBeNull();
        expect(await wrong.text()).toContain('Invalid username or password.');

        const unknown = await postForm('/nojs/login', { username: 'Nobody', password: PASSWORD });
        expect(unknown.status).toBe(401);
        expect(unknown.headers.get('set-cookie')).toBeNull();

        const cookie = await login();
        const tampered = await request('/nojs/app', {
            headers: { Cookie: `hrt_nojs_session=${cookie.split('.')[0]}.bad` },
        });
        expect(tampered.status).toBe(303);
        expect(tampered.headers.get('location')).toBe('/nojs/login');

        const invalid = await request('/nojs/app', { headers: { Cookie: 'hrt_nojs_session=not-a-jwt' } });
        expect(invalid.status).toBe(303);
    });

    it('enforces login lockout after repeated failures', async () => {
        for (let i = 0; i < 5; i++) {
            const attempt = await postForm('/nojs/login', { username: 'Alice', password: `wrong-${i}-Password!` });
            expect(attempt.status).toBe(401);
        }
        const row = db
            .prepare('SELECT failed_attempts, locked_until FROM login_backoff WHERE account = ?')
            .get('alice') as {
            failed_attempts: number;
            locked_until: number;
        };
        expect(row.failed_attempts).toBeGreaterThanOrEqual(5);
        expect(row.locked_until).toBeGreaterThan(Math.floor(Date.now() / 1000));

        const locked = await postForm('/nojs/login', { username: 'Alice', password: PASSWORD });
        expect(locked.status).toBe(429);
        expect(Number(locked.headers.get('retry-after'))).toBeGreaterThan(0);
        expect(locked.headers.get('set-cookie')).toBeNull();
        expect(Number((db.prepare('SELECT COUNT(*) AS cnt FROM sessions').get() as { cnt: number }).cnt)).toBe(0);
    });

    it('supports TOTP and backup-code sign-in for accounts with two-factor authentication', async () => {
        const secret = generateTOTPSecret();
        db.prepare('UPDATE users SET totp_secret = ? WHERE id = ?').run(secret, 'user-1');

        const noCode = await postForm('/nojs/login', { username: 'Alice', password: PASSWORD });
        expect(noCode.status).toBe(401);
        expect(await noCode.text()).toContain('Two-factor code required');
        expect(noCode.headers.get('set-cookie')).toBeNull();

        const step = Math.floor(Date.now() / 1000 / 30);
        const code = await hotp(secret, step);
        const withTotp = await postForm('/nojs/login', { username: 'Alice', password: PASSWORD, code });
        expect(withTotp.status).toBe(303);
        expect(withTotp.headers.get('location')).toBe('/nojs/app');
        expect(withTotp.headers.get('set-cookie')).toContain('hrt_nojs_session=');

        const replay = await postForm('/nojs/login', { username: 'Alice', password: PASSWORD, code });
        expect(replay.status).toBe(401);

        const codes = await generateAndStoreBackupCodes(env, 'user-1', JWT_SECRET);
        const withBackup = await postForm('/nojs/login', { username: 'Alice', password: PASSWORD, code: codes[0] });
        expect(withBackup.status).toBe(303);
        expect(withBackup.headers.get('set-cookie')).toContain('hrt_nojs_session=');

        const backupReplay = await postForm('/nojs/login', { username: 'Alice', password: PASSWORD, code: codes[0] });
        expect(backupReplay.status).toBe(401);
        expect(await backupReplay.text()).toContain('Invalid or expired code');
    });

    it('rate-limits registration attempts per client when a trusted IP is available', async () => {
        (env as unknown as { TRUSTED_IP_SOURCE: string }).TRUSTED_IP_SOURCE = 'cf';
        for (let i = 0; i < 10; i++) {
            const attempt = await postForm(
                '/nojs/register',
                { username: 'bad name!', password: PASSWORD, confirm: PASSWORD },
                { 'CF-Connecting-IP': '203.0.113.10' },
            );
            expect(attempt.status).toBe(400);
        }
        const limited = await postForm(
            '/nojs/register',
            { username: 'ValidName', password: PASSWORD, confirm: PASSWORD },
            { 'CF-Connecting-IP': '203.0.113.10' },
        );
        expect(limited.status).toBe(429);
        expect(limited.headers.get('retry-after')).toBe('60');
        expect(db.prepare('SELECT id FROM users WHERE username = ?').get('ValidName')).toBeUndefined();

        // Another client address has its own bucket.
        const otherClient = await postForm(
            '/nojs/register',
            { username: 'ValidName', password: PASSWORD, confirm: PASSWORD },
            { 'CF-Connecting-IP': '203.0.113.11' },
        );
        expect(otherClient.status).toBe(303);
    });

    it('uses a shared emergency registration limit instead of one unknown-client bucket for everything', async () => {
        for (let i = 0; i < 30; i++) {
            const attempt = await postForm('/nojs/register', {
                username: 'bad name!',
                password: PASSWORD,
                confirm: PASSWORD,
            });
            expect(attempt.status).toBe(400);
        }
        const limited = await postForm('/nojs/register', {
            username: 'ValidName',
            password: PASSWORD,
            confirm: PASSWORD,
        });
        expect(limited.status).toBe(429);
        expect(limited.headers.get('retry-after')).toBe('60');
    });

    it('adds, lists, escapes, and validates doses', async () => {
        const cookie = await login();
        const created = await postForm(
            '/nojs/doses',
            {
                taken_date: '2026-02-03',
                taken_time: '08:15',
                drug: '<b>Estradiol & friends</b>',
                dose: '4.5',
                unit: 'mg',
                route: 'injection',
                note: 'site: left <script>alert(1)</script> & "ok"',
            },
            { Cookie: cookie },
        );
        expect(created.status).toBe(303);
        expect(created.headers.get('location')).toBe('/nojs/app');

        const row = db.prepare('SELECT * FROM nojs_doses WHERE user_id = ?').get('user-1') as Record<string, unknown>;
        expect(row.taken_date).toBe('2026-02-03');
        expect(row.taken_time).toBe('08:15');
        expect(row.drug).toBe('<b>Estradiol & friends</b>');
        expect(row.dose).toBe(4.5);
        expect(row.unit).toBe('mg');
        expect(row.route).toBe('injection');

        const page = await request('/nojs/app', { headers: { Cookie: cookie } });
        const html = await page.text();
        expect(page.status).toBe(200);
        expect(html).toContain('1 dose stored.');
        expect(html).toContain('&lt;b&gt;Estradiol &amp; friends&lt;/b&gt;');
        expect(html).not.toContain('<b>Estradiol & friends</b>');
        expect(html).not.toContain('<script>alert(1)</script>');
        expect(html).toContain('&lt;script&gt;alert(1)&lt;/script&gt;');
        expect(html).toContain('&quot;ok&quot;');

        const invalidCases: Array<Record<string, string>> = [
            {
                taken_date: '2026-02-30',
                taken_time: '',
                drug: 'Estradiol',
                dose: '4',
                unit: 'mg',
                route: '',
                note: '',
            },
            {
                taken_date: '2026-02-03',
                taken_time: '25:00',
                drug: 'Estradiol',
                dose: '4',
                unit: 'mg',
                route: '',
                note: '',
            },
            {
                taken_date: '2026-02-03',
                taken_time: '',
                drug: 'Estradiol',
                dose: '0',
                unit: 'mg',
                route: '',
                note: '',
            },
            {
                taken_date: '2026-02-03',
                taken_time: '',
                drug: 'Estradiol',
                dose: '4',
                unit: 'kg',
                route: '',
                note: '',
            },
            {
                taken_date: '2026-02-03',
                taken_time: '',
                drug: '',
                dose: '4',
                unit: 'mg',
                route: '',
                note: '',
            },
            {
                taken_date: '2026-02-03',
                taken_time: '',
                drug: 'Estradiol',
                dose: '4',
                unit: 'mg',
                route: '',
                note: 'x'.repeat(501),
            },
        ];
        for (const fields of invalidCases) {
            const response = await postForm('/nojs/doses', fields, { Cookie: cookie });
            expect(response.status).toBe(400);
            expect(await response.text()).toContain('Could not complete that request');
        }
        expect(doseCount()).toBe(1);

        const badTime = await postForm(
            '/nojs/doses',
            {
                taken_date: '2026-02-03',
                taken_time: '25:00',
                drug: 'Estradiol',
                dose: '4',
                unit: 'mg',
                route: '',
                note: '',
            },
            { Cookie: cookie },
        );
        expect(await badTime.text()).toContain('Enter a valid time (HH:MM).');

        const unauthenticated = await postForm('/nojs/doses', {
            taken_date: '2026-02-03',
            taken_time: '',
            drug: 'Estradiol',
            dose: '4',
            unit: 'mg',
            route: '',
            note: '',
        });
        expect(unauthenticated.status).toBe(303);
        expect(unauthenticated.headers.get('location')).toBe('/nojs/login');
        expect(doseCount()).toBe(1);
    });

    it('deletes only the signed-in user’s doses and clears the logbook only with confirmation', async () => {
        const cookie = await login();
        seedDose('dose-1', 'user-1', { date: '2026-01-01' });
        seedDose('dose-2', 'user-1', { date: '2026-01-02' });
        seedUser('user-2', 'Bob');
        seedDose('dose-3', 'user-2');

        const foreign = await postForm('/nojs/doses/dose-3/delete', {}, { Cookie: cookie });
        expect(foreign.status).toBe(404);
        expect(doseCount('user-2')).toBe(1);

        const missing = await postForm('/nojs/doses/no-such-id/delete', {}, { Cookie: cookie });
        expect(missing.status).toBe(404);

        const deleted = await postForm('/nojs/doses/dose-1/delete', {}, { Cookie: cookie });
        expect(deleted.status).toBe(303);
        expect(deleted.headers.get('location')).toBe('/nojs/app');
        expect(doseCount('user-1')).toBe(1);

        const clearWithoutConfirm = await postForm('/nojs/doses/clear', {}, { Cookie: cookie });
        expect(clearWithoutConfirm.status).toBe(400);
        expect(await clearWithoutConfirm.text()).toContain('Tick the confirmation box');
        expect(doseCount('user-1')).toBe(1);

        const cleared = await postForm('/nojs/doses/clear', { confirm: 'DELETE' }, { Cookie: cookie });
        expect(cleared.status).toBe(303);
        expect(doseCount('user-1')).toBe(0);
        expect(doseCount('user-2')).toBe(1);

        const unauth = await postForm('/nojs/doses/clear', { confirm: 'DELETE' });
        expect(unauth.status).toBe(303);
        expect(unauth.headers.get('location')).toBe('/nojs/login');
    });

    it('exports all of the user’s doses as a JSON attachment, oldest first', async () => {
        const cookie = await login();
        seedDose('dose-2', 'user-1', {
            date: '2026-02-01',
            time: '20:00',
            drug: 'Progesterone',
            dose: 200,
            unit: 'mg',
            route: 'oral',
            note: 'night',
        });
        seedDose('dose-1', 'user-1', {
            date: '2026-01-15',
            time: '08:00',
            drug: 'Estradiol',
            dose: 4,
            unit: 'mg',
            route: 'injection',
        });
        seedUser('user-2', 'Bob');
        seedDose('dose-3', 'user-2');

        const response = await request('/nojs/export', { headers: { Cookie: cookie } });
        expect(response.status).toBe(200);
        expect(response.headers.get('content-type')).toContain('application/json');
        expect(response.headers.get('content-disposition')).toBe('attachment; filename="hrt-nojs-export.json"');
        expect(response.headers.get('cache-control')).toBe('no-store');
        expect(response.headers.get('x-robots-tag')).toContain('noindex');

        const body = (await response.json()) as {
            format: string;
            version: number;
            exported_at: string;
            notice: string;
            account: { username: string };
            doses: Array<Record<string, unknown>>;
        };
        expect(body.format).toBe('hrt-nojs-log');
        expect(body.version).toBe(1);
        expect(body.notice.toLowerCase()).toContain('not encrypted');
        expect(body.account.username).toBe('Alice');
        expect(body.doses).toHaveLength(2);
        expect(body.doses[0]).toEqual({
            taken_date: '2026-01-15',
            taken_time: '08:00',
            drug: 'Estradiol',
            dose: 4,
            unit: 'mg',
            route: 'injection',
            note: '',
        });
        expect(body.doses[1].drug).toBe('Progesterone');
        expect(JSON.stringify(body)).not.toContain('Bob');

        const unauth = await request('/nojs/export');
        expect(unauth.status).toBe(303);
        expect(unauth.headers.get('location')).toBe('/nojs/login');
    });

    it('logs out by deleting the session row and clearing the cookie', async () => {
        const cookie = await login();
        const before = await request('/nojs/app', { headers: { Cookie: cookie } });
        expect(before.status).toBe(200);
        expect(Number((db.prepare('SELECT COUNT(*) AS cnt FROM sessions').get() as { cnt: number }).cnt)).toBe(1);

        const logout = await postForm('/nojs/logout', {}, { Cookie: cookie });
        expect(logout.status).toBe(303);
        expect(logout.headers.get('location')).toBe('/nojs');
        expect(logout.headers.get('set-cookie')).toContain('Max-Age=0');
        expect(Number((db.prepare('SELECT COUNT(*) AS cnt FROM sessions').get() as { cnt: number }).cnt)).toBe(0);

        const after = await request('/nojs/app', { headers: { Cookie: cookie } });
        expect(after.status).toBe(303);
        expect(after.headers.get('location')).toBe('/nojs/login');
    });

    it('removes nojs_doses rows when the account is deleted', async () => {
        const cookie = await login();
        seedDose('dose-1', 'user-1');

        const apiLogin = await request('/api/login', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ username: 'Alice', password: PASSWORD }),
        });
        expect(apiLogin.status).toBe(200);
        const { token } = (await apiLogin.json()) as { token: string };

        const deletion = await request('/api/user/me', {
            method: 'DELETE',
            headers: {
                'Content-Type': 'application/json',
                Authorization: `Bearer ${token}`,
                Origin: ORIGIN,
            },
            body: JSON.stringify({ password: PASSWORD }),
        });
        expect(deletion.status).toBe(200);
        expect(doseCount()).toBe(0);
        expect(
            Number((db.prepare('SELECT COUNT(*) AS cnt FROM users WHERE id = ?').get('user-1') as { cnt: number }).cnt),
        ).toBe(0);

        const after = await request('/nojs/app', { headers: { Cookie: cookie } });
        expect(after.status).toBe(303);
        expect(after.headers.get('location')).toBe('/nojs/login');
    });

    it('does not merge sign-in attempts from address-less clients into one per-IP bucket', async () => {
        for (let i = 0; i < 10; i++) {
            const attempt = await postForm('/nojs/login', {
                username: `nobody${i}`,
                password: 'Wrong-Password-123!',
            });
            expect(attempt.status).toBe(401);
        }
        const alice = await postForm('/nojs/login', { username: 'Alice', password: PASSWORD });
        expect(alice.status).toBe(303);
    });

    it('requires sign-in for account settings and renders the forms without scripts', async () => {
        const anonymous = await request('/nojs/account');
        expect(anonymous.status).toBe(303);
        expect(anonymous.headers.get('location')).toBe('/nojs/login');

        const cookie = await login();
        const account = await request('/nojs/account', { headers: { Cookie: cookie } });
        const html = await account.text();
        expect(account.status).toBe(200);
        expect(account.headers.get('content-security-policy')).toBe(NOJS_CSP);
        expect(account.headers.get('x-robots-tag')).toContain('noindex');
        expect(html).toContain('Account settings');
        expect(html).toContain('Change password');
        expect(html).toContain('Generate new backup codes');
        expect(html).toContain('Delete my account');
        expect(html).toContain('action="/nojs/account/password"');
        expect(html).toContain('href="/nojs/account"');
        expect(html).not.toContain('<script');

        const landing = await request('/nojs?deleted=1');
        expect(landing.status).toBe(200);
        expect(await landing.text()).toContain('Your account and all of its data were deleted.');
    });

    it('changes the password, signs out other sessions, and validates the form', async () => {
        const NEW_PASSWORD = 'New-Str0ng-Passw0rd!2026';
        const cookie = await login();
        db.prepare(
            "INSERT INTO sessions (id, user_id, device_info, ip, created_at, last_used_at) VALUES ('other-session', 'user-1', 'x', 'x', unixepoch(), unixepoch())",
        ).run();

        const csrf = await postForm(
            '/nojs/account/password',
            {
                current_password: PASSWORD,
                new_password: NEW_PASSWORD,
                confirm_password: NEW_PASSWORD,
            },
            { Cookie: cookie, Origin: 'https://evil.example' },
        );
        expect(csrf.status).toBe(403);

        const wrongCurrent = await postForm(
            '/nojs/account/password',
            {
                current_password: 'Wrong-Password-123!',
                new_password: NEW_PASSWORD,
                confirm_password: NEW_PASSWORD,
            },
            { Cookie: cookie },
        );
        expect(wrongCurrent.status).toBe(401);
        expect(await wrongCurrent.text()).toContain('Current password is incorrect.');

        const mismatch = await postForm(
            '/nojs/account/password',
            {
                current_password: PASSWORD,
                new_password: NEW_PASSWORD,
                confirm_password: 'Different-Passw0rd!2026',
            },
            { Cookie: cookie },
        );
        expect(mismatch.status).toBe(400);
        expect(await mismatch.text()).toContain('New passwords do not match.');

        const weak = await postForm(
            '/nojs/account/password',
            { current_password: PASSWORD, new_password: 'short', confirm_password: 'short' },
            { Cookie: cookie },
        );
        expect(weak.status).toBe(400);

        const changed = await postForm(
            '/nojs/account/password',
            {
                current_password: PASSWORD,
                new_password: NEW_PASSWORD,
                confirm_password: NEW_PASSWORD,
            },
            { Cookie: cookie },
        );
        expect(changed.status).toBe(303);
        expect(changed.headers.get('location')).toBe('/nojs/account?updated=password');

        expect(db.prepare("SELECT id FROM sessions WHERE id = 'other-session'").get()).toBeUndefined();
        expect(
            Number(
                (
                    db.prepare('SELECT COUNT(*) AS cnt FROM sessions WHERE user_id = ?').get('user-1') as {
                        cnt: number;
                    }
                ).cnt,
            ),
        ).toBe(1);

        const oldLogin = await postForm('/nojs/login', { username: 'Alice', password: PASSWORD });
        expect(oldLogin.status).toBe(401);
        const newLogin = await postForm('/nojs/login', { username: 'Alice', password: NEW_PASSWORD });
        expect(newLogin.status).toBe(303);

        const account = await request('/nojs/account?updated=password', { headers: { Cookie: cookie } });
        expect(await account.text()).toContain('Password updated. Other sessions have been signed out.');
    });

    it('requires a valid second factor for account changes when two-factor authentication is active', async () => {
        const NEW_PASSWORD = 'New-Str0ng-Passw0rd!2026';
        const secret = generateTOTPSecret();
        db.prepare('UPDATE users SET totp_secret = ? WHERE id = ?').run(secret, 'user-1');
        const backupCodes = await generateAndStoreBackupCodes(env, 'user-1', JWT_SECRET);

        const loginResponse = await postForm('/nojs/login', {
            username: 'Alice',
            password: PASSWORD,
            code: backupCodes[0],
        });
        expect(loginResponse.status).toBe(303);
        const cookie = sessionCookie(loginResponse);

        const missing = await postForm(
            '/nojs/account/password',
            { current_password: PASSWORD, new_password: NEW_PASSWORD, confirm_password: NEW_PASSWORD },
            { Cookie: cookie },
        );
        expect(missing.status).toBe(403);
        expect(await missing.text()).toContain('Enter your authenticator code or a backup code');

        const invalid = await postForm(
            '/nojs/account/password',
            {
                current_password: PASSWORD,
                new_password: NEW_PASSWORD,
                confirm_password: NEW_PASSWORD,
                code: 'not-a-code',
            },
            { Cookie: cookie },
        );
        expect(invalid.status).toBe(401);
        expect(await invalid.text()).toContain('Invalid or already-used second-factor code.');

        const step = Math.floor(Date.now() / 1000 / 30);
        const code = await hotp(secret, step);
        const changed = await postForm(
            '/nojs/account/password',
            {
                current_password: PASSWORD,
                new_password: NEW_PASSWORD,
                confirm_password: NEW_PASSWORD,
                code,
            },
            { Cookie: cookie },
        );
        expect(changed.status).toBe(303);
        const oldLogin = await postForm('/nojs/login', { username: 'Alice', password: PASSWORD, code });
        expect(oldLogin.status).toBe(401);
        expect(
            Number(
                (
                    db.prepare('SELECT COUNT(*) AS cnt FROM users WHERE id = ?').get('user-1') as {
                        cnt: number;
                    }
                ).cnt,
            ),
        ).toBe(1);
    });

    it('regenerates backup codes once, replaces the old set, and shows the new codes', async () => {
        const secret = generateTOTPSecret();
        db.prepare('UPDATE users SET totp_secret = ? WHERE id = ?').run(secret, 'user-1');
        const oldCodes = await generateAndStoreBackupCodes(env, 'user-1', JWT_SECRET);
        const loginResponse = await postForm('/nojs/login', {
            username: 'Alice',
            password: PASSWORD,
            code: oldCodes[0],
        });
        expect(loginResponse.status).toBe(303);
        const cookie = sessionCookie(loginResponse);

        const missing = await postForm(
            '/nojs/account/backup-codes',
            { password: PASSWORD, code: '' },
            { Cookie: cookie },
        );
        expect(missing.status).toBe(403);
        expect(await missing.text()).toContain('Enter your authenticator code or a backup code');

        const wrongPassword = await postForm(
            '/nojs/account/backup-codes',
            { password: 'Wrong-Password-123!', code: oldCodes[1] },
            { Cookie: cookie },
        );
        expect(wrongPassword.status).toBe(401);
        expect(await wrongPassword.text()).toContain('Current password is incorrect.');

        const regenerated = await postForm(
            '/nojs/account/backup-codes',
            { password: PASSWORD, code: oldCodes[1] },
            { Cookie: cookie },
        );
        expect(regenerated.status).toBe(200);
        const html = await regenerated.text();
        expect(html).toContain('New backup codes');
        expect(html).toContain('Backup codes regenerated');
        const newCodes = [...html.matchAll(/<li><code>([A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4})<\/code><\/li>/g)].map(
            match => match[1],
        );
        expect(newCodes).toHaveLength(8);
        expect(new Set(newCodes).size).toBe(8);
        expect(
            Number(
                (
                    db
                        .prepare('SELECT COUNT(*) AS cnt FROM backup_codes WHERE user_id = ? AND used_at IS NULL')
                        .get('user-1') as { cnt: number }
                ).cnt,
            ),
        ).toBe(8);

        const oldLogin = await postForm('/nojs/login', {
            username: 'Alice',
            password: PASSWORD,
            code: oldCodes[2],
        });
        expect(oldLogin.status).toBe(401);
        const newLogin = await postForm('/nojs/login', {
            username: 'Alice',
            password: PASSWORD,
            code: newCodes[0],
        });
        expect(newLogin.status).toBe(303);
    });

    it('deletes the account from the No-JS page after password, second factor, and confirmation checks', async () => {
        const secret = generateTOTPSecret();
        db.prepare('UPDATE users SET totp_secret = ? WHERE id = ?').run(secret, 'user-1');
        const backupCodes = await generateAndStoreBackupCodes(env, 'user-1', JWT_SECRET);
        seedDose('dose-1', 'user-1');
        const loginResponse = await postForm('/nojs/login', {
            username: 'Alice',
            password: PASSWORD,
            code: backupCodes[0],
        });
        expect(loginResponse.status).toBe(303);
        const cookie = sessionCookie(loginResponse);

        const csrf = await postForm(
            '/nojs/account/delete',
            { password: PASSWORD, code: backupCodes[1], confirm: 'DELETE' },
            { Cookie: cookie, Origin: 'https://evil.example' },
        );
        expect(csrf.status).toBe(403);

        const unconfirmed = await postForm(
            '/nojs/account/delete',
            { password: PASSWORD, code: backupCodes[1] },
            { Cookie: cookie },
        );
        expect(unconfirmed.status).toBe(400);
        expect(await unconfirmed.text()).toContain('Tick the confirmation box');

        const wrongPassword = await postForm(
            '/nojs/account/delete',
            { password: 'Wrong-Password-123!', code: backupCodes[1], confirm: 'DELETE' },
            { Cookie: cookie },
        );
        expect(wrongPassword.status).toBe(401);

        const missingCode = await postForm(
            '/nojs/account/delete',
            { password: PASSWORD, code: '', confirm: 'DELETE' },
            { Cookie: cookie },
        );
        expect(missingCode.status).toBe(403);

        const deleted = await postForm(
            '/nojs/account/delete',
            { password: PASSWORD, code: backupCodes[1], confirm: 'DELETE' },
            { Cookie: cookie },
        );
        expect(deleted.status).toBe(303);
        expect(deleted.headers.get('location')).toBe('/nojs?deleted=1');
        expect(deleted.headers.get('set-cookie')).toContain('Max-Age=0');

        for (const table of ['users', 'nojs_doses', 'sessions', 'backup_codes', 'passkeys']) {
            expect(Number((db.prepare(`SELECT COUNT(*) AS cnt FROM ${table}`).get() as { cnt: number }).cnt)).toBe(0);
        }

        const landing = await request('/nojs?deleted=1');
        expect(await landing.text()).toContain('Your account and all of its data were deleted.');
        const after = await request('/nojs/app', { headers: { Cookie: cookie } });
        expect(after.status).toBe(303);
        expect(after.headers.get('location')).toBe('/nojs/login');
    });
});
