import { useState } from 'preact/hooks';
import { api } from '../api/client.ts';
import { invalidate, useQuery } from '../api/query.ts';
import type { TotpStatus } from '../api/types.ts';
import { dateTime } from '../lib/format.ts';
import { PASSWORD_HINT, passwordProblem } from '../lib/password.ts';
import { useSession } from '../session.tsx';
import { Button, Dialog, Facts, Load, Notice, Page, Secret, Section, Status, toast } from '../ui/core.tsx';
import { FormDialog, TextField } from '../ui/form.tsx';
import { QrCode } from '../ui/qr.tsx';
import { roleName, Tokens } from './users.tsx';
import { tr } from '../lib/i18n.ts';

const TOTP = '/api/wwg/totp';

export function Me() {
  const { user, can } = useSession();
  // 用身份服务登录的人在这里没有密码，密码和两步验证都在那边设。
  const sso = !!user.idp_id;
  const totp = useQuery<TotpStatus>(sso ? null : TOTP);
  const [open, setOpen] = useState<'password' | 'enable' | 'disable' | null>(null);
  const close = () => setOpen(null);
  return (
    <Page title={tr('common.my_account')}>
      <Facts
        items={[
          [tr('common.name_2'), user.name || '—'],
          [tr('common.email'), user.email],
          [tr('common.role'), roleName(user.role)],
          [tr('me.this_session'), dateTime(user.last_login)],
        ]}
      />
      {sso ? (
        <p class="footnote">{tr('me.you_sign_in_with_an_identity')}</p>
      ) : (
        <>
          <Section
            title={tr('common.password')}
            actions={<Button onClick={() => setOpen('password')}>{tr('me.change_password')}</Button>}
          >
            <p class="hint">{tr('me.changing_it_signs_you_out')}</p>
          </Section>
          <Section
            title={tr('me.two_factor_authentication')}
            lead={tr('me.asks_for_6_digits_from_your_phones')}
            actions={
              totp.data &&
              (totp.data.enabled ? (
                <Button onClick={() => setOpen('disable')}>{tr('me.turn_off_two_factor_authentication')}</Button>
              ) : (
                <Button onClick={() => setOpen('enable')}>{tr('me.turn_on_two_factor_authentication')}</Button>
              ))
            }
          >
            <Load q={totp}>
              {(t) => (
                <>
                  {t.required && !t.enabled && <Notice kind="warn">{tr('me.your_administrator_requires_two')}</Notice>}
                  <Status tone={t.enabled ? 'good' : 'off'}>{t.enabled ? tr('me.on') : tr('me.off')}</Status>
                </>
              )}
            </Load>
          </Section>
        </>
      )}
      {can('pats') && <Tokens userId={user.id} />}
      {open === 'password' && <ChangePassword onClose={close} />}
      {open === 'enable' && <EnableTotp onClose={close} />}
      {open === 'disable' && <DisableTotp onClose={close} />}
    </Page>
  );
}

function ChangePassword({ onClose }: { onClose: () => void }) {
  const { user } = useSession();
  const [old, setOld] = useState('');
  const [next, setNext] = useState('');
  const [again, setAgain] = useState('');
  return (
    <FormDialog
      center
      title={tr('me.change_password')}
      action={tr('common.edit')}
      onClose={onClose}
      validate={() =>
        !old
          ? tr('me.enter_your_current_password')
          : (passwordProblem(next) ?? (next !== again ? tr('me.the_two_new_passwords_dont_match') : null))
      }
      submit={async () => {
        await api('PUT', `/api/users/${user.id}/password`, { old_password: old, new_password: next });
        toast(tr('me.password_changed'));
      }}
    >
      <TextField
        label={tr('me.current_password')}
        type="password"
        autocomplete="current-password"
        value={old}
        onChange={setOld}
        autofocus
      />
      <TextField
        label={tr('me.new_password')}
        type="password"
        autocomplete="new-password"
        value={next}
        onChange={setNext}
        hint={PASSWORD_HINT}
      />
      <TextField
        label={tr('me.new_password_again')}
        type="password"
        autocomplete="new-password"
        value={again}
        onChange={setAgain}
      />
    </FormDialog>
  );
}

function EnableTotp({ onClose }: { onClose: () => void }) {
  const [password, setPassword] = useState('');
  const [code, setCode] = useState('');
  const [setup, setSetup] = useState<{ secret: string; uri: string } | null>(null);
  const [recovery, setRecovery] = useState<string[] | null>(null);
  if (recovery)
    return (
      <Dialog
        title={tr('me.save_your_recovery_codes')}
        onClose={onClose}
        footer={
          <Button kind="primary" onClick={onClose}>
            {tr('common.i_have_saved_it')}
          </Button>
        }
      >
        <div class="prose">
          <p>{tr('me.two_factor_authentication_is_on_if')}</p>
          <Secret text={recovery.join('\n')} label={tr('me.copy_recovery_codes')} />
        </div>
      </Dialog>
    );
  if (setup)
    return (
      <FormDialog
        key="code"
        center
        title={tr('me.turn_on_two_factor_authentication')}
        action={tr('me.turn_on')}
        onClose={onClose}
        validate={() => (/^\d{6}$/.test(code.trim()) ? null : tr('me.enter_the_6_digits_from_your'))}
        submit={async () => {
          const r = await api<{ recovery_codes: string[] }>('POST', `${TOTP}/confirm`, { code: code.trim() });
          await invalidate(TOTP);
          setRecovery(r.recovery_codes);
          return false;
        }}
      >
        <div class="totp">
          <QrCode text={setup.uri} label={tr('me.two_factor_qr_code')} />
          <div class="prose">
            <p>{tr('me.scan_it_with_an_authenticator_app')}</p>
            <p class="hint">{tr('me.cant_scan_it_enter_this_key_by_hand')}</p>
            <Secret text={setup.secret} label={tr('me.copy_key')} />
          </div>
        </div>
        <TextField
          label={tr('me.n_6_digits_from_the_authenticator')}
          autocomplete="one-time-code"
          value={code}
          onChange={setCode}
          autofocus
        />
      </FormDialog>
    );
  return (
    <FormDialog
      key="password"
      center
      title={tr('me.turn_on_two_factor_authentication')}
      action={tr('me.next')}
      onClose={onClose}
      validate={() => (password ? null : tr('me.enter_your_password'))}
      submit={async () => {
        setSetup(await api<{ secret: string; uri: string }>('POST', TOTP, { password }));
        return false;
      }}
    >
      <TextField
        label={tr('me.confirm_your_password_first')}
        type="password"
        autocomplete="current-password"
        value={password}
        onChange={setPassword}
        autofocus
      />
    </FormDialog>
  );
}

function DisableTotp({ onClose }: { onClose: () => void }) {
  const [password, setPassword] = useState('');
  const [code, setCode] = useState('');
  return (
    <FormDialog
      center
      title={tr('me.turn_off_two_factor_authentication')}
      action={tr('me.turn_off')}
      onClose={onClose}
      validate={() =>
        !password ? tr('me.enter_your_password') : !code.trim() ? tr('me.enter_a_two_factor_or_recovery_code') : null
      }
      submit={async () => {
        await api('POST', `${TOTP}/disable`, { password, code: code.trim() });
        toast(tr('me.two_factor_authentication_is_off'));
        await invalidate(TOTP);
      }}
    >
      <TextField
        label={tr('common.password')}
        type="password"
        autocomplete="current-password"
        value={password}
        onChange={setPassword}
        autofocus
      />
      <TextField label={tr('me.two_factor_or_recovery_code')} autocomplete="one-time-code" value={code} onChange={setCode} />
    </FormDialog>
  );
}
