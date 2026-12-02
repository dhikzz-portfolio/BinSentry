import { test, expect } from '@playwright/test';
import { writeFileSync } from 'node:fs';

const report = {
  id: 'synthetic-1',
  filename: 'synthetic-sample.bin',
  file_size: 32,
  sha256: 'synthetic-sha256',
  mime_type: 'application/octet-stream',
  created_at: '2026-01-01T00:00:00Z',
  verdict: 'suspicious',
  score: 87,
  entropy: 7.25,
  iocs: [{ type: 'url', value: 'hxxps://example.invalid/payload' }],
  yara_matches: [{ name: 'SyntheticRule', level: 'high', description: 'Synthetic test finding' }],
  metadata: { source: 'synthetic fixture' },
  reasons: [{ category: 'ioc', reason: 'Synthetic indicator present' }],
};

test.beforeEach(async ({ page }) => {
  await page.route('**/api/reports', async route => {
    if (route.request().method() === 'GET') return route.fulfill({ json: [report] });
    return route.continue();
  });
  await page.route('**/api/reports/synthetic-1', async route => {
    if (route.request().method() === 'GET') return route.fulfill({ json: report });
    if (route.request().method() === 'DELETE') return route.fulfill({ status: 204, body: '' });
    return route.continue();
  });
  await page.route('**/api/rules', route => route.fulfill({ json: { rules: [], yara: { status: 'available' } } }));
  await page.route('**/health', route => route.fulfill({ json: { status: 'ok' } }));
  await page.route('**/api/analyze', async route => {
    expect(route.request().method()).toBe('POST');
    return route.fulfill({ status: 201, json: report });
  });
});

test('loads a report and renders analysis findings', async ({ page }) => {
  await page.goto('/');
  await expect(page.getByText('API CONNECTED')).toBeVisible();
  await expect(page.getByText('synthetic-sample.bin')).toBeVisible();
  await page.getByRole('button', { name: /synthetic-sample.bin/ }).click();
  await expect(page.getByRole('heading', { name: 'synthetic-sample.bin' })).toBeVisible();
  await expect(page.getByText('hxxps://example.invalid/payload')).toBeVisible();
  await expect(page.getByText('SyntheticRule')).toBeVisible();
  await expect(page.getByText('synthetic fixture')).toBeVisible();
});

test('uploads a synthetic file and shows the returned report', async ({ page }) => {
  await page.goto('/');
  await page.locator('input[type=file]').setInputFiles({
    name: 'synthetic-upload.bin',
    mimeType: 'application/octet-stream',
    buffer: Buffer.from('synthetic bytes only'),
  });
  await expect(page.getByRole('heading', { name: 'synthetic-sample.bin' })).toBeVisible();
  await expect(page.getByText('Synthetic indicator present')).toBeVisible();
});

test('rejects an oversized synthetic file before upload', async ({ page }) => {
  await page.goto('/');
  const oversized = test.info().outputPath('too-large.bin');
  writeFileSync(oversized, Buffer.alloc(50 * 1024 * 1024 + 1));
  await page.locator('input[type=file]').setInputFiles(oversized);
  await expect(page.getByText('File is too large. Maximum accepted size is 50.00 MB.')).toBeVisible();
});
