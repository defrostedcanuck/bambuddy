import { useState } from 'react';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { KeyRound, Loader2 } from 'lucide-react';
import { api } from '../api/client';
import { Button } from './Button';
import { CopyButton } from './CopyButton';

interface WebhookSigningSecretProps {
  /** The saved webhook provider; undefined while it is being created. */
  providerId?: number;
  hasSecret: boolean;
}

/**
 * The signing secret of a webhook provider (#4144). The server makes it and
 * returns it once; this shows it until the dialog closes, with a copy button.
 * Afterwards only "signed" or "not signed" is known.
 */
export function WebhookSigningSecret({ providerId, hasSecret }: WebhookSigningSecretProps) {
  const { t } = useTranslation();
  const queryClient = useQueryClient();
  const [signed, setSigned] = useState(hasSecret);
  const [secret, setSecret] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const create = useMutation({
    mutationFn: () => api.regenerateWebhookSigningSecret(providerId as number),
    onSuccess: (result) => {
      setSecret(result.signing_secret);
      setSigned(true);
      setError(null);
      queryClient.invalidateQueries({ queryKey: ['notification-providers'] });
    },
    onError: (err: Error) => setError(err.message),
  });
  const remove = useMutation({
    mutationFn: () => api.removeWebhookSigningSecret(providerId as number),
    onSuccess: () => {
      setSecret(null);
      setSigned(false);
      setError(null);
      queryClient.invalidateQueries({ queryKey: ['notification-providers'] });
    },
    onError: (err: Error) => setError(err.message),
  });
  const busy = create.isPending || remove.isPending;

  return (
    <div className="space-y-2 rounded-lg border border-bambu-dark-tertiary p-3" data-testid="webhook-signing-secret">
      <div className="flex items-center gap-2 text-sm text-white">
        <KeyRound className="w-4 h-4" />
        {t('notifications.signingSecret')}
      </div>
      <p className="text-xs text-bambu-gray">{t('notifications.signingSecretHelp')}</p>
      {providerId === undefined ? (
        <p className="text-xs text-bambu-gray">{t('notifications.signingSecretSaveFirst')}</p>
      ) : (
        <>
          <p className="text-xs text-white">
            {signed ? t('notifications.signingSecretOn') : t('notifications.signingSecretOff')}
          </p>
          {secret && (
            <div className="space-y-1">
              <div className="flex items-center rounded bg-bambu-dark px-2 py-1">
                <code className="flex-1 break-all text-xs text-white" data-testid="webhook-signing-secret-value">
                  {secret}
                </code>
                <CopyButton value={secret} />
              </div>
              <p className="text-xs text-amber-500">{t('notifications.signingSecretShownOnce')}</p>
            </div>
          )}
          <div className="flex gap-2">
            <Button type="button" variant="secondary" disabled={busy} onClick={() => create.mutate()}>
              {create.isPending && <Loader2 className="w-4 h-4 animate-spin" />}
              {signed ? t('notifications.signingSecretRegenerate') : t('notifications.signingSecretCreate')}
            </Button>
            {signed && (
              <Button type="button" variant="secondary" disabled={busy} onClick={() => remove.mutate()}>
                {remove.isPending && <Loader2 className="w-4 h-4 animate-spin" />}
                {t('notifications.signingSecretRemove')}
              </Button>
            )}
          </div>
          {signed && <p className="text-xs text-bambu-gray">{t('notifications.signingSecretReplaceNote')}</p>}
        </>
      )}
      {error && <p className="text-xs text-red-500">{error}</p>}
    </div>
  );
}
