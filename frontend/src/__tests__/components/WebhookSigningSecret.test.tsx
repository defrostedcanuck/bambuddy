/**
 * A webhook's signing secret (#4144): the server makes it and returns it once,
 * the dialog shows it with a copy button until it closes, and afterwards only
 * says whether deliveries are signed.
 */

import { describe, it, expect, afterEach } from 'vitest';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { http, HttpResponse } from 'msw';
import { render } from '../utils';
import { server } from '../mocks/server';
import { WebhookSigningSecret } from '../../components/WebhookSigningSecret';

afterEach(() => {
  server.resetHandlers();
});

describe('WebhookSigningSecret', () => {
  it('asks to save a new webhook first', () => {
    render(<WebhookSigningSecret hasSecret={false} />);

    expect(screen.getByText('Save the webhook first, then create its signing secret.')).toBeInTheDocument();
    expect(screen.queryByRole('button')).not.toBeInTheDocument();
  });

  it('creates a secret and shows it once', async () => {
    let calls = 0;
    server.use(
      http.post('*/api/v1/notifications/7/signing-secret', () => {
        calls += 1;
        return HttpResponse.json({ signing_secret: 'whsec_abc123' });
      }),
    );
    render(<WebhookSigningSecret providerId={7} hasSecret={false} />);
    expect(screen.getByText('Deliveries are not signed.')).toBeInTheDocument();

    await userEvent.click(screen.getByRole('button', { name: 'Create secret' }));

    await waitFor(() => expect(screen.getByTestId('webhook-signing-secret-value')).toHaveTextContent('whsec_abc123'));
    expect(calls).toBe(1);
    expect(screen.getByText('Copy this secret now. It is not shown again.')).toBeInTheDocument();
    expect(screen.getByText('Deliveries are signed.')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'New secret' })).toBeInTheDocument();
  });

  it('stops signing', async () => {
    server.use(http.delete('*/api/v1/notifications/7/signing-secret', () => HttpResponse.json({ id: 7 })));
    render(<WebhookSigningSecret providerId={7} hasSecret />);
    expect(screen.queryByTestId('webhook-signing-secret-value')).not.toBeInTheDocument();

    await userEvent.click(screen.getByRole('button', { name: 'Stop signing' }));

    await waitFor(() => expect(screen.getByText('Deliveries are not signed.')).toBeInTheDocument());
    expect(screen.queryByRole('button', { name: 'Stop signing' })).not.toBeInTheDocument();
  });
});
