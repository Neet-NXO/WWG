import { useEffect, useRef, useState } from 'preact/hooks';
import { api, ApiError, errorText } from '../api/client.ts';
import type { User } from '../api/types.ts';
import { PASSWORD_HINT, passwordProblem } from '../lib/password.ts';
import { Button, type Children, Notice } from '../ui/core.tsx';
import { TextField } from '../ui/form.tsx';
import { lang, say, tr } from '../lib/i18n.ts';
import { languages, setLanguage } from '../lib/language.ts';

/** 登录前的几个页面共用的窄版面。 */
export function Gate({ title, lead, children }: { title: string; lead?: Children; children: Children }) {
  useEffect(() => {
    document.title = title;
  }, [title]);
  return (
    <main class="gate">
      <div>
        <h1>{title}</h1>
        {lead && <p class="lead">{lead}</p>}
        {children}
        <nav class="langs" aria-label={tr('common.language')}>
          {languages.map((l) => (
            <button key={l.id} type="button" lang={l.id} aria-current={l.id === lang} onClick={() => setLanguage(l.id)}>
              {l.label}
            </button>
          ))}
        </nav>
      </div>
    </main>
  );
}

function login(email: string, password: string, code?: string): Promise<User> {
  return api<User>('POST', '/api/wwg/login', { email, password, ...(code ? { code } : {}) });
}

export function Login({ onDone }: { onDone: (u: User) => void }) {
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [code, setCode] = useState('');
  const [needCode, setNeedCode] = useState(false);
  const [error, setError] = useState('');
  const [refused, setRefused] = useState('');
  const [busy, setBusy] = useState(false);
  const [providers, setProviders] = useState<{ id: string; name: string }[]>([]);
  const codeBox = useRef<HTMLDivElement>(null);

  useEffect(() => {
    // 单点登录没有成功时，控制器把原因写在地址的 # 后面。看过就去掉，刷新后不再出现。
    const why = /^#sso_error=(.*)$/.exec(location.hash)?.[1];
    if (why) {
      try {
        setRefused(say(decodeURIComponent(why)));
      } catch {
        setRefused(tr('login.single_sign_on_didnt_work_try_again'));
      }
      history.replaceState(null, '', location.pathname + location.search);
    }
    // 单点登录还没有实现的控制器会返回 404，当作没有配置。
    api<{ id: string; name: string }[]>('GET', '/api/wwg/login/providers').then(setProviders, () => {});
  }, []);
  useEffect(() => {
    if (needCode) codeBox.current?.querySelector('input')?.focus();
  }, [needCode]);

  const submit = async (e: Event) => {
    e.preventDefault();
    setBusy(true);
    setError('');
    try {
      onDone(await login(email.trim(), password, code.trim()));
    } catch (err) {
      setBusy(false);
      if (err instanceof ApiError && err.body.totp_required && !needCode) {
        setNeedCode(true);
        return;
      }
      setError(errorText(err));
    }
  };
  return (
    <Gate title={tr('login.sign_in')}>
      {refused && <Notice kind="warn">{refused}</Notice>}
      <form class="form" onSubmit={(e) => void submit(e)}>
        <TextField
          label={tr('common.email')}
          type="email"
          name="email"
          autocomplete="username"
          required
          autofocus
          value={email}
          onChange={setEmail}
        />
        <TextField
          label={tr('common.password')}
          type="password"
          name="password"
          autocomplete="current-password"
          required
          value={password}
          onChange={setPassword}
        />
        {needCode && (
          <div ref={codeBox}>
            <TextField
              label={tr('login.two_factor_code')}
              hint={tr('login.the_6_digits_from_your')}
              name="code"
              autocomplete="one-time-code"
              required
              value={code}
              onChange={setCode}
            />
          </div>
        )}
        {error && <Notice kind="bad">{error}</Notice>}
        <Button kind="primary" type="submit" busy={busy}>
          {tr('login.sign_in')}
        </Button>
      </form>
      {providers.length > 0 && (
        <div class="providers">
          {providers.map((p) => (
            <a key={p.id} class="btn plain" href={`/api/wwg/login/oidc/${encodeURIComponent(p.id)}`}>
              {tr('login.sign_in_with', { name: p.name })}
            </a>
          ))}
        </div>
      )}
    </Gate>
  );
}

export function Setup({ onDone }: { onDone: (u: User) => void }) {
  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [code, setCode] = useState(() => new URLSearchParams(location.hash.slice(1)).get('code') ?? '');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    // 建立码只用一次，不留在地址栏和历史记录里。
    if (location.hash) history.replaceState(null, '', location.pathname);
  }, []);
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
      await api('POST', '/api/setup', {
        name: name.trim(),
        email: email.trim(),
        password,
        setup_code: code.trim(),
      });
      onDone(await login(email.trim(), password));
    } catch (err) {
      setBusy(false);
      setError(errorText(err));
    }
  };
  return (
    <Gate title={tr('login.create_administrator_account')} lead={tr('login.this_controller_has_no')}>
      <form class="form" onSubmit={(e) => void submit(e)}>
        <TextField
          label={tr('login.setup_code')}
          hint={tr('login.run_wwg_ctl_web_on_the_server_to')}
          required
          value={code}
          onChange={setCode}
        />
        <TextField label={tr('login.name')} name="name" autocomplete="name" required value={name} onChange={setName} />
        <TextField
          label={tr('common.email')}
          hint={tr('login.used_to_sign_in_no_mail_is_sent')}
          type="email"
          name="email"
          autocomplete="username"
          required
          value={email}
          onChange={setEmail}
        />
        <TextField
          label={tr('common.password')}
          hint={PASSWORD_HINT}
          type="password"
          name="password"
          autocomplete="new-password"
          required
          value={password}
          onChange={setPassword}
        />
        {error && <Notice kind="bad">{error}</Notice>}
        <Button kind="primary" type="submit" busy={busy}>
          {tr('common.create_account')}
        </Button>
      </form>
    </Gate>
  );
}
