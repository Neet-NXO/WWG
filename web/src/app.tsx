import { useCallback, useEffect, useMemo, useRef, useState } from 'preact/hooks';
import { api, ApiError, errorText, setUnauthorizedHandler } from './api/client.ts';
import { clearCache } from './api/query.ts';
import type { InstanceStatus, User } from './api/types.ts';
import { match, navigate, useLocation } from './lib/router.ts';
import { getTheme, setTheme, type Theme } from './lib/theme.ts';
import { Login, Setup } from './pages/login.tsx';
import { Invite } from './pages/invite.tsx';
import { routes } from './routes.tsx';
import { type Feature, makeSession, type Module, SessionContext } from './session.tsx';
import {
  A,
  Button,
  cx,
  Empty,
  IconButton,
  LinkButton,
  MenuButton,
  MenuContext,
  Notice,
  Overlays,
  Page,
  useDismiss,
} from './ui/core.tsx';
import { Close, Globe } from './ui/icons.tsx';
import { lang, tr } from './lib/i18n.ts';
import { languages, setLanguage } from './lib/language.ts';

interface NavItem {
  href: string;
  label: string;
  /** 能看其中任何一个模块就显示。 */
  needs?: Module[];
  /** 服务端做好了这项功能才显示。 */
  feature?: Feature;
}

const nav: { title?: string; items: NavItem[] }[] = [
  {
    items: [
      { href: '/', label: tr('common.overview') },
      { href: '/peers', label: tr('common.devices') },
      { href: '/speedtests', label: tr('common.speed_test'), needs: ['speedtests'] },
    ],
  },
  {
    title: tr('app.access'),
    items: [
      { href: '/policies', label: tr('common.access_policies'), needs: ['policies'] },
      { href: '/groups', label: tr('common.groups'), needs: ['groups'] },
      { href: '/posture-checks', label: tr('common.posture_checks'), needs: ['posture_checks'] },
      { href: '/setup-keys', label: tr('common.setup_keys'), needs: ['setup_keys'] },
    ],
  },
  {
    title: tr('app.networking'),
    items: [
      { href: '/networks', label: tr('common.private_networks'), needs: ['networks'] },
      { href: '/exits', label: tr('common.exit_nodes'), needs: ['exit_nodes', 'exit_routes'] },
      { href: '/routes', label: tr('common.network_routes'), needs: ['routes'] },
      { href: '/dns', label: tr('common.dns'), needs: ['dns', 'nameservers'] },
    ],
  },
  {
    title: tr('app.administration'),
    items: [
      { href: '/users', label: tr('common.users'), needs: ['users'] },
      { href: '/events', label: tr('events.records'), needs: ['events'] },
      {
        href: '/integrations',
        label: tr('integrations.integrations'),
        needs: ['notifications', 'event_streaming'],
      },
      { href: '/settings', label: tr('common.settings'), needs: ['settings', 'accounts'] },
    ],
  },
];

type Boot =
  | { kind: 'loading' }
  | { kind: 'failed'; message: string }
  | { kind: 'setup' }
  | { kind: 'login' }
  | { kind: 'ready'; user: User };

export function App() {
  const [boot, setBoot] = useState<Boot>({ kind: 'loading' });
  const loc = useLocation();
  const invite = match('/invite/:token', loc.path);

  const start = async () => {
    try {
      const inst = await api<InstanceStatus>('GET', '/api/instance');
      if (inst.setup_required) {
        setBoot({ kind: 'setup' });
        return;
      }
      const user = await api<User>('GET', '/api/users/current');
      setBoot({ kind: 'ready', user });
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) setBoot({ kind: 'login' });
      else setBoot({ kind: 'failed', message: errorText(e) });
    }
  };
  useEffect(() => {
    setUnauthorizedHandler(() => {
      clearCache();
      setBoot({ kind: 'login' });
    });
  }, []);
  // 打开邀请链接的人还没有账号，设好密码离开这一页之后才查登录状态。
  useEffect(() => {
    if (!invite) void start();
  }, [!invite]);

  const enter = (user: User) => {
    clearCache();
    if (location.pathname === '/setup' || location.pathname.startsWith('/invite/')) navigate('/', { replace: true });
    setBoot({ kind: 'ready', user });
  };
  const logout = async () => {
    try {
      await api('POST', '/api/wwg/logout');
    } finally {
      clearCache();
      setBoot({ kind: 'login' });
    }
  };

  let body;
  if (invite) body = <Invite token={invite.token!} />;
  else if (boot.kind === 'loading') body = <p class="loading boot">{tr('app.connecting_to_the_controller')}</p>;
  else if (boot.kind === 'failed') {
    body = (
      <div class="boot">
        <Notice kind="bad" action={<Button onClick={() => void start()}>{tr('common.retry')}</Button>}>
          {boot.message}
        </Notice>
      </div>
    );
  } else if (boot.kind === 'setup') body = <Setup onDone={enter} />;
  else if (boot.kind === 'login') body = <Login onDone={enter} />;
  else body = <Shell user={boot.user} onLogout={logout} />;

  return (
    <>
      {body}
      <Overlays />
    </>
  );
}

function Shell({ user, onLogout }: { user: User; onLogout: () => Promise<void> }) {
  const session = useMemo(() => makeSession(user), [user]);
  const loc = useLocation();
  const [open, setOpen] = useState(false);
  const openMenu = useCallback(() => setOpen(true), []);
  const side = useRef<HTMLElement>(null);
  useDismiss(side, open, () => setOpen(false));
  useEffect(() => setOpen(false), [loc.path]);

  const active = (href: string) => (href === '/' ? loc.path === '/' : loc.path === href || loc.path.startsWith(`${href}/`));

  let page;
  for (const r of routes) {
    const params = match(r.path, loc.path);
    if (params) {
      page = <r.page key={r.keep ?? params.id ?? r.path} {...params} />;
      break;
    }
  }

  return (
    <SessionContext.Provider value={session}>
      <div class="shell">
        <aside class={cx('side', open && 'open')} ref={side}>
          <div class="side-head">
            <Wordmark />
            <IconButton label={tr('app.close_menu')} onClick={() => setOpen(false)}>
              <Close />
            </IconButton>
          </div>
          <nav aria-label={tr('app.main_menu')}>
            {nav.map((g) => {
              const items = g.items.filter(
                (i) => (!i.needs || i.needs.some((m) => session.can(m))) && (!i.feature || session.has(i.feature)),
              );
              if (items.length === 0) return null;
              return (
                <div key={g.title ?? ''} class="nav-group">
                  {g.title && <h2>{g.title}</h2>}
                  {items.map((i) => (
                    <A key={i.href} href={i.href} aria-current={active(i.href) ? 'page' : undefined}>
                      {i.label}
                    </A>
                  ))}
                </div>
              );
            })}
          </nav>
          <div class="side-foot">
            <MenuButton
              label={tr('common.my_account')}
              items={[
                { label: tr('common.my_account'), run: () => navigate('/me') },
                { label: tr('app.sign_out'), run: () => void onLogout() },
              ]}
            >
              <span class="who">{user.name || user.email}</span>
            </MenuButton>
            <MenuButton
              label={tr('common.language')}
              icon={<Globe />}
              items={languages.map((l) => ({ label: l.label, current: l.id === lang, run: () => setLanguage(l.id) }))}
            />
            <ThemeButton />
          </div>
        </aside>
        <MenuContext.Provider value={openMenu}>
          {page ?? (
            <Page title={tr('app.page_not_found')}>
              <Empty
                title={tr('app.the_address_may_be_wrong_or_the')}
                action={<LinkButton href="/">{tr('app.back_to_overview')}</LinkButton>}
              />
            </Page>
          )}
        </MenuContext.Provider>
      </div>
    </SessionContext.Provider>
  );
}

function Wordmark() {
  return (
    <A href="/" class="wordmark" aria-label={tr('app.wwg_overview')}>
      <svg viewBox="0 0 32 32" width="22" height="22" aria-hidden="true">
        <path class="tx" d="M3 15V9l6-2 5 5 6-7 9 6v4z" />
        <path class="rx" d="M3 18v4l7 3 5-5 6 6 8-4v-4z" />
      </svg>
      WWG
    </A>
  );
}

const themeNames: Record<Theme, string> = { auto: tr('app.match_system'), light: tr('app.light'), dark: tr('app.dark') };

function ThemeButton() {
  const [t, set] = useState(getTheme);
  const next: Record<Theme, Theme> = { auto: 'light', light: 'dark', dark: 'auto' };
  return (
    <button
      type="button"
      class="theme"
      title={tr('app.change_appearance')}
      onClick={() => {
        setTheme(next[t]);
        set(next[t]);
      }}
    >
      {themeNames[t]}
    </button>
  );
}
