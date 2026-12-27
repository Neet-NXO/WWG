import { useState } from 'preact/hooks';
import { api, errorText } from '../api/client.ts';
import { useQuery } from '../api/query.ts';
import type { UserInviteInfo } from '../api/types.ts';
import { PASSWORD_HINT, passwordProblem } from '../lib/password.ts';
import { navigate } from '../lib/router.ts';
import { Button, Load, Notice, toast } from '../ui/core.tsx';
import { TextField } from '../ui/form.tsx';
import { Gate } from './login.tsx';
import { tr } from '../lib/i18n.ts';

export function Invite({ token }: { token: string }) {
  const path = `/api/users/invites/${encodeURIComponent(token)}`;
  const q = useQuery<UserInviteInfo>(path);
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const submit = async (e: Event) => {
    e.preventDefault();
    const bad = passwordProblem(password);
    if (bad) {
      setError(bad);
      return;
    }
    setBusy(true);
    setError('');
    try {
      await api('POST', `${path}/accept`, { password });
      toast(tr('invite.your_account_is_ready_sign_in'));
      navigate('/', { replace: true });
    } catch (err) {
      setBusy(false);
      setError(errorText(err));
    }
  };
  return (
    <Gate title={tr('invite.accept_invitation')}>
      <Load q={q}>
        {(i) =>
          i.valid ? (
            <form class="form" onSubmit={(e) => void submit(e)}>
              <p>{tr('invite.invited_to_join_this_network_set_a', { invited_by: i.invited_by, name: i.name, email: i.email })}</p>
              <input type="email" name="email" autocomplete="username" value={i.email} hidden readOnly />
              <TextField
                label={tr('common.password')}
                hint={PASSWORD_HINT}
                type="password"
                autocomplete="new-password"
                required
                autofocus
                value={password}
                onChange={setPassword}
              />
              {error && <Notice kind="bad">{error}</Notice>}
              <Button kind="primary" type="submit" busy={busy}>
                {tr('common.create_account')}
              </Button>
            </form>
          ) : (
            <Notice kind="warn">{tr('invite.this_invitation_has_expired_or_was', { invited_by: i.invited_by })}</Notice>
          )
        }
      </Load>
    </Gate>
  );
}
