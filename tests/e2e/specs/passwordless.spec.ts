import { test, expect, Page } from '@playwright/test';
import { LoginPage } from '../helpers/login.js';
import { OtpForm } from '../helpers/otp-form.js';
import { mailpit } from '../setup/mailpit.js';

const REALM = 'test-passwordless';
const IP_LIMIT_REALM = 'test-passwordless-ip-limit';

class EmailPasswordlessPage {
  constructor(private page: Page) {}

  async enterEmail(email: string) {
    await this.page.fill('#username', email);
    await this.page.click('#kc-login');
  }

  async expectEmailForm() {
    await expect(this.page.locator('#username')).toBeVisible();
  }

  async expectEmailFormError() {
    await expect(this.page.locator('#input-error-username, .alert-error, .kc-feedback-text')).toBeVisible();
  }

  async completeProfileIfShown() {
    const firstName = this.page.locator('#firstName');
    if (await firstName.isVisible({ timeout: 5000 }).catch(() => false)) {
      await firstName.fill('Jane');
      await this.page.locator('#lastName').fill('Doe');
      await this.page.locator('#kc-update-profile-form input[type="submit"]').click();
    }
  }

  async expectProfileFormShown() {
    await expect(this.page.locator('#firstName')).toBeVisible({ timeout: 10000 });
  }

  async expectProfileFormNotShown() {
    await expect(this.page.locator('#firstName')).not.toBeVisible({ timeout: 3000 });
  }
}

async function loginWithCode(page: Page, loginPage: LoginPage, email: string) {
  const otpForm = new OtpForm(page);
  await otpForm.expectVisible();

  const email_ = await mailpit.waitForMessage(email);
  const code = mailpit.extractOtpCode(email_);
  expect(code).not.toBeNull();

  await otpForm.enterCode(code!);
}

async function assertNoMessageTo(email: string) {
  const deadline = Date.now() + 3000;
  while (Date.now() < deadline) {
    const messages = await mailpit.getMessages();
    if (messages.messages.some((m) => m.To.some((t) => t.Address === email))) {
      throw new Error(`Unexpected code email was sent to ${email}`);
    }
    await new Promise((resolve) => setTimeout(resolve, 500));
  }
}

test.describe('Email OTP Passwordless', () => {
  test('new email: code arrives, profile is asked once, login completes', async ({ page }) => {
    const loginPage = new LoginPage(page);
    const form = new EmailPasswordlessPage(page);
    const email = 'pwless-new-user@test.local';

    await loginPage.goto(REALM);
    await form.expectEmailForm();

    await form.enterEmail(email);
    await loginWithCode(page, loginPage, email);

    await form.expectProfileFormShown();
    await form.completeProfileIfShown();

    await loginPage.expectLoggedIn();
  });

  test('existing email: code arrives, no profile prompt, login completes', async ({ page }) => {
    const loginPage = new LoginPage(page);
    const form = new EmailPasswordlessPage(page);
    const email = 'existing-user@test.local';

    await loginPage.goto(REALM);
    await form.enterEmail(email);
    await loginWithCode(page, loginPage, email);

    await form.expectProfileFormNotShown();
    await loginPage.expectLoggedIn();
  });

  test('non-email input is rejected without sending a code', async ({ page }) => {
    const loginPage = new LoginPage(page);
    const form = new EmailPasswordlessPage(page);

    await loginPage.goto(REALM);

    // the native type=email field blocks submission in the browser
    await form.enterEmail('alice');
    await expect(page.locator('#username:invalid')).toBeVisible();
    await form.expectEmailForm();
    await expect(page.locator('#email-otp')).not.toBeVisible();

    // a client that bypasses browser validation is rejected by the server
    await page.fill('#username', 'alice');
    await page.evaluate(() => {
      (document.querySelector('#kc-email-login-form') as HTMLFormElement).submit();
    });
    await form.expectEmailFormError();
    await form.expectEmailForm();
    await expect(page.locator('#email-otp')).not.toBeVisible();
  });

  test('wrong code is rejected, the correct code still completes the login', async ({ page }) => {
    const loginPage = new LoginPage(page);
    const form = new EmailPasswordlessPage(page);
    const otpForm = new OtpForm(page);
    const email = 'pwless-wrong-code@test.local';

    await loginPage.goto(REALM);
    await form.enterEmail(email);

    await otpForm.expectVisible();
    const message = await mailpit.waitForMessage(email);
    const code = mailpit.extractOtpCode(message);
    expect(code).not.toBeNull();

    await otpForm.enterCode('WRONG1');
    await otpForm.expectError();

    await otpForm.enterCode(code!);
    await form.expectProfileFormShown();
    await form.completeProfileIfShown();
    await loginPage.expectLoggedIn();
  });

  test('per-IP issuance limit: third code from the same IP is refused', async ({ page }) => {
    const loginPage = new LoginPage(page);
    const form = new EmailPasswordlessPage(page);
    const otpForm = new OtpForm(page);
    const first = 'pwless-ip-1@test.local';
    const second = 'pwless-ip-2@test.local';
    const third = 'pwless-ip-3@test.local';

    await loginPage.goto(IP_LIMIT_REALM);

    await form.enterEmail(first);
    await otpForm.expectVisible();
    expect(mailpit.extractOtpCode(await mailpit.waitForMessage(first))).not.toBeNull();

    await loginPage.goto(IP_LIMIT_REALM);
    await form.enterEmail(second);
    await otpForm.expectVisible();
    expect(mailpit.extractOtpCode(await mailpit.waitForMessage(second))).not.toBeNull();

    await loginPage.goto(IP_LIMIT_REALM);
    await form.enterEmail(third);
    await otpForm.expectVisible();
    await otpForm.expectError();
    await assertNoMessageTo(third);
  });
});
