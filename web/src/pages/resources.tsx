import { useEffect, useMemo, useState } from 'preact/hooks';
import { api } from '../api/client.ts';
import { useQuery } from '../api/query.ts';
import type { ExitNode, Network, NetworkResource, Resource } from '../api/types.ts';
import { useSession } from '../session.tsx';
import type { PickItem } from '../ui/form.tsx';
import { tr } from '../lib/i18n.ts';

export interface FlatResource extends NetworkResource {
  network: Network;
}

/** 所有内网里的资源。接口按内网分开给，这里合在一起供挑选和显示名称。 */
export function useResources(): { items: PickItem[]; map: Map<string, FlatResource>; loading: boolean } {
  const { can } = useSession();
  const nets = useQuery<Network[]>(can('networks') ? '/api/networks' : null);
  const [all, setAll] = useState<FlatResource[] | null>(null);
  useEffect(() => {
    if (!nets.data) return;
    let on = true;
    Promise.all(
      nets.data.map((network) =>
        network.resources.length === 0
          ? []
          : api<NetworkResource[]>('GET', `/api/networks/${network.id}/resources`).then(
              (l) => l.map((r) => ({ ...r, network })),
              // 可能刚被别人删掉，不能连累别的内网。
              () => [],
            ),
      ),
    ).then((x) => on && setAll(x.flat()));
    return () => {
      on = false;
    };
  }, [nets.data]);
  return useMemo(() => {
    const list = all ?? [];
    return {
      loading: can('networks') && all === null,
      map: new Map(list.map((r) => [r.id, r])),
      items: list.map((r) => ({
        id: r.id,
        label: r.name,
        note: tr('resources.text', { name: r.network.name, address: r.address }),
      })),
    };
  }, [all]);
}

export function useExitNodes() {
  const { can } = useSession();
  const q = useQuery<ExitNode[]>(can('exit_nodes') ? '/api/exit-nodes' : null);
  const map = useMemo(() => new Map((q.data ?? []).map((e) => [e.id, e])), [q.data]);
  return { ...q, map };
}

export const resourceTypes: Record<Resource['type'], string> = {
  host: tr('resources.host'),
  subnet: tr('common.ip_range'),
  domain: tr('common.domain'),
  peer: tr('common.device'),
  exit_node: tr('common.exit_node'),
};
