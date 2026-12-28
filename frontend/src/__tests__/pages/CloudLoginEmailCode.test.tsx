/**
 * "Email me a code instead": Bambu emails a sign-in code without a password,
 * then the existing code step (/cloud/verify) finishes the sign-in.
 */

import { describe, it, expect } from 'vitest';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { useTranslation } from 'react-i18next';
import { http, HttpResponse } from 'msw';
import { render } from '../utils';
import { LoginForm } from '../../pages/ProfilesPage';
import { server } from '../mocks/server';

function Harness({ onSuccess = () => {} }: { onSuccess?: () => void }) {
  const { t } = useTranslation();
  return <LoginForm onSuccess={onSuccess} t={t} />;
}

describe('Bambu Cloud sign-in with an emailed code', () => {
  it('needs an email before it can ask for a code', async () => {
    render(<Harness />);
    expect(await screen.findByRole('button', { name: /email me a code instead/i })).toBeDisabled();
  });

  it('asks for a code without a password, then verifies it', async () => {
    let codeRequest: unknown = null;
    let verifyRequest: unknown = null;
    let loginCalled = false;
    server.use(
      http.post('/api/v1/cloud/login', () => {
        loginCalled = true;
        return HttpResponse.json({ success: false, message: 'unexpected' });
      }),
      http.post('/api/v1/cloud/email-code', async ({ request }) => {
        codeRequest = await request.json();
        return HttpResponse.json({
          success: false,
          needs_verification: true,
          verification_type: 'email',
          message: 'Verification code sent to email',
        });
      }),
      http.post('/api/v1/cloud/verify', async ({ request }) => {
        verifyRequest = await request.json();
        return HttpResponse.json({ success: true, message: 'Login successful' });
      }),
    );

    let signedIn = false;
    render(<Harness onSuccess={() => (signedIn = true)} />);
    const user = userEvent.setup();
    await user.type(await screen.findByPlaceholderText('your@email.com'), 'user@example.com');
    await user.click(screen.getByRole('button', { name: /email me a code instead/i }));

    const codeInput = await screen.findByPlaceholderText('000000');
    expect(codeRequest).toEqual({ email: 'user@example.com', region: 'global' });
    expect(loginCalled).toBe(false);

    await user.type(codeInput, '123456');
    await user.click(screen.getByRole('button', { name: /verify/i }));

    await waitFor(() => expect(signedIn).toBe(true));
    expect(verifyRequest).toMatchObject({ email: 'user@example.com', code: '123456', region: 'global' });
  });

  it('shows the official-sign-in-page message when Bambu refuses', async () => {
    const message =
      'Bambu Cloud would not send a sign-in code to Bambuddy. Request the code from the official Bambu Lab sign-in page (bambulab.com) instead.';
    server.use(
      http.post('/api/v1/cloud/email-code', () =>
        HttpResponse.json({
          success: false,
          needs_verification: false,
          reason: 'email_code_unavailable',
          message,
        }),
      ),
    );

    render(<Harness />);
    const user = userEvent.setup();
    await user.type(await screen.findByPlaceholderText('your@email.com'), 'user@example.com');
    await user.click(screen.getByRole('button', { name: /email me a code instead/i }));

    await waitFor(() => expect(screen.getByText(message)).toBeInTheDocument());
    expect(screen.queryByPlaceholderText('000000')).not.toBeInTheDocument();
  });
});
