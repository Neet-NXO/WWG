import type { ComponentType } from 'preact';
import { Dns, ZonePage } from './pages/dns.tsx';
import { Events } from './pages/events.tsx';
import { Exits } from './pages/exits.tsx';
import { Groups } from './pages/groups.tsx';
import { Integrations } from './pages/integrations.tsx';
import { Me } from './pages/me.tsx';
import { NetworkPage, Networks } from './pages/networks.tsx';
import { Overview } from './pages/overview.tsx';
import { PeerPage } from './pages/peer.tsx';
import { PeersPage } from './pages/peers.tsx';
import { Policies } from './pages/policies.tsx';
import { PostureChecks } from './pages/posture.tsx';
import { Routes } from './pages/routes.tsx';
import { Settings } from './pages/settings.tsx';
import { SetupKeys } from './pages/setup-keys.tsx';
import { SpeedTests } from './pages/speedtests.tsx';
import { Traffic } from './pages/traffic.tsx';
import { UserPage, Users } from './pages/users.tsx';

export interface Route {
  path: string;
  // 参数来自地址，各页面自己声明需要哪几个。
  page: ComponentType<any>;
  /** 参数变化时保留页面状态，不重新建立。 */
  keep?: string;
}

export const routes: Route[] = [
  { path: '/', page: Overview },
  { path: '/peers', page: PeersPage },
  { path: '/peers/:id', page: PeerPage },
  { path: '/peers/:id/:tab', page: PeerPage },
  { path: '/speedtests', page: SpeedTests, keep: 'speedtests' },
  { path: '/speedtests/:id', page: SpeedTests, keep: 'speedtests' },
  { path: '/policies', page: Policies },
  { path: '/groups', page: Groups },
  { path: '/posture-checks', page: PostureChecks },
  { path: '/setup-keys', page: SetupKeys },
  { path: '/networks', page: Networks },
  { path: '/networks/:id', page: NetworkPage },
  { path: '/exits', page: Exits },
  { path: '/exits/:tab', page: Exits },
  { path: '/routes', page: Routes },
  { path: '/dns', page: Dns },
  { path: '/dns/:tab', page: Dns },
  { path: '/dns/zones/:id', page: ZonePage },
  { path: '/users', page: Users },
  { path: '/users/service', page: () => <Users tab="service" /> },
  { path: '/users/invites', page: () => <Users tab="invites" /> },
  { path: '/users/:id', page: UserPage },
  { path: '/events', page: Events },
  { path: '/events/traffic', page: Traffic },
  { path: '/integrations', page: Integrations },
  { path: '/integrations/:tab', page: Integrations },
  { path: '/settings', page: Settings },
  { path: '/settings/:tab', page: Settings },
  { path: '/me', page: Me },
];
