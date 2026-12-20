import { expect, test } from '@playwright/test';

test('does not load synthetic data and requires the AWS path', async ({ page }) => {
  await page.goto('/');
  await expect(page).toHaveTitle('FrostWatch SOC');
  const configurationRequired = page.getByRole('heading', { name: 'AWS configuration required' });
  if (await configurationRequired.isVisible()) {
    await expect(page.getByText(/No synthetic dashboard/)).toBeVisible();
  } else {
    await expect(page.getByRole('heading', { name: 'Sign in to the operations console' })).toBeVisible();
  }
  await expect(page.getByText(/synthetic dashboard/i)).toHaveCount(0);
});
