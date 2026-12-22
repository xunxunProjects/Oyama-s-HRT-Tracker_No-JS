import { expect, test } from '@playwright/test';
import { readFile } from 'node:fs/promises';
import { API_ORIGIN, SYNTHETIC_PASSWORD } from './helpers';

test.use({ javaScriptEnabled: false });

test('the server-rendered logbook works with JavaScript disabled', async ({ page }) => {
    const username = `nojs${Date.now().toString(36)}${Math.floor(Math.random() * 900 + 100)}`;

    await page.goto(`${API_ORIGIN}/nojs`);
    await expect(page.getByRole('heading', { name: 'HRT logbook without JavaScript' })).toBeVisible();
    await expect(page.getByText('Privacy warning: this mode is server-readable.')).toBeVisible();
    await expect(page.locator('script')).toHaveCount(0);

    await page.locator('#main').getByRole('link', { name: 'Create account' }).click();
    await expect(page).toHaveURL(`${API_ORIGIN}/nojs/register`);
    await page.getByLabel('Username').fill(username);
    await page.getByLabel('Password', { exact: true }).fill(SYNTHETIC_PASSWORD);
    await page.getByLabel('Confirm password').fill(SYNTHETIC_PASSWORD);
    await page.getByRole('button', { name: 'Create account' }).click();

    await expect(page).toHaveURL(`${API_ORIGIN}/nojs/app`);
    await expect(page.getByRole('heading', { name: 'Your dose logbook' })).toBeVisible();
    await expect(page.getByText(username)).toBeVisible();
    await expect(page.locator('script')).toHaveCount(0);

    await page.getByLabel('Date', { exact: true }).fill('2026-03-02');
    await page.getByLabel('Time (optional)').fill('09:30');
    await page.getByLabel('Drug', { exact: true }).fill('Estradiol valerate');
    await page.getByLabel('Dose', { exact: true }).fill('4');
    await page.getByLabel('Unit').selectOption('mg');
    await page.getByLabel('Route (optional)').selectOption('injection');
    await page.getByLabel('Note (optional)').fill('E2E no-JS dose');
    await page.getByRole('button', { name: 'Add dose' }).click();

    await expect(page).toHaveURL(`${API_ORIGIN}/nojs/app`);
    const table = page.locator('table.dose-table');
    await expect(table.getByText('Estradiol valerate')).toBeVisible();
    await expect(table.getByText('E2E no-JS dose')).toBeVisible();
    await expect(table.getByText('2026-03-02')).toBeVisible();
    await expect(table.getByText('4 mg')).toBeVisible();

    const [download] = await Promise.all([
        page.waitForEvent('download'),
        page.getByRole('link', { name: 'Download JSON export' }).click(),
    ]);
    expect(download.suggestedFilename()).toBe('hrt-nojs-export.json');
    const exported = JSON.parse(await readFile((await download.path())!, 'utf8')) as {
        format: string;
        account: { username: string };
        doses: Array<Record<string, unknown>>;
    };
    expect(exported.format).toBe('hrt-nojs-log');
    expect(exported.account.username).toBe(username);
    expect(exported.doses).toEqual([
        {
            taken_date: '2026-03-02',
            taken_time: '09:30',
            drug: 'Estradiol valerate',
            dose: 4,
            unit: 'mg',
            route: 'injection',
            note: 'E2E no-JS dose',
        },
    ]);

    await page.getByLabel('I understand that all doses in this No-JS logbook will be permanently deleted.').check();
    await page.getByRole('button', { name: 'Delete all doses' }).click();
    await expect(page).toHaveURL(`${API_ORIGIN}/nojs/app`);
    await expect(page.getByText('No doses logged yet.')).toBeVisible();

    await page.getByRole('button', { name: 'Sign out' }).click();
    await expect(page).toHaveURL(`${API_ORIGIN}/nojs`);
    await expect(page.locator('#main').getByRole('link', { name: 'Sign in' })).toBeVisible();
});
