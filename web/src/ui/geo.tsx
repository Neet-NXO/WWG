import { useEffect, useState } from 'preact/hooks';
import { api, errorText } from '../api/client.ts';
import { invalidate, useQuery } from '../api/query.ts';
import type { GeoStatus } from '../api/types.ts';
import { bytes } from '../lib/format.ts';
import { say, tr } from '../lib/i18n.ts';
import { useSession } from '../session.tsx';
import { Button, Facts, Notice } from './core.tsx';
import { SegmentedField } from './form.tsx';

// 地区数据库：记着每个公网地址在哪个国家、哪个城市。管理员点了控制器才去下载。

const GEO = '/api/wwg/geo';

/** 控制器用的是哪一份数据。正在下载时隔一会儿再问，换好后重取与地区有关的内容。 */
export function useGeo() {
  const { has } = useSession();
  const [busy, setBusy] = useState(false);
  const q = useQuery<GeoStatus>(has('geo_check') ? GEO : null, busy ? 1500 : undefined);
  const now = !!q.data?.busy;
  useEffect(() => {
    if (busy && !now) void invalidate('/api/locations', '/api/peers');
    setBusy(now);
  }, [now]);
  return q;
}

/** 数据的许可要求：显示国家或城市的页面都要写明来源。 */
export function GeoCredit() {
  const credit = useGeo().data?.credit;
  return credit ? (
    <p class="credit">
      <a href={credit.url} target="_blank" rel="noopener">
        {credit.text}
      </a>
    </p>
  ) : null;
}

/** 两种数据的大小，单位 MB。下载前就要告诉管理员。 */
const sizes = { countries: { down: 4, disk: 8 }, cities: { down: 60, disk: 125 } };

/** 选好精细程度再下载，下载时显示进度。 */
function Download({ g }: { g: GeoStatus }) {
  const [detail, setDetail] = useState<keyof typeof sizes>(g.cities ? 'cities' : 'countries');
  const [sending, setSending] = useState(false);
  const [error, setError] = useState('');
  if (g.busy)
    return (
      <div class="geo-download" role="status">
        <progress max={g.total ?? undefined} value={g.total ? g.received : undefined} />
        <p class="hint">
          {g.total && g.received >= g.total
            ? tr('geo.checking_what_was_downloaded')
            : g.total
              ? tr('geo.downloading_of', { got: bytes(g.received), total: bytes(g.total) })
              : tr('geo.downloading', { got: bytes(g.received) })}
        </p>
      </div>
    );
  const go = async () => {
    setSending(true);
    setError('');
    try {
      await api('POST', GEO, { cities: detail === 'cities' });
      await invalidate(GEO);
    } catch (e) {
      setError(errorText(e));
    }
    setSending(false);
  };
  const bad = error || (g.error && say(g.error));
  return (
    <div class="geo-download">
      {bad && <Notice kind="bad">{bad}</Notice>}
      <SegmentedField
        label={tr('geo.detail')}
        value={detail}
        onChange={setDetail}
        options={[
          { value: 'countries', label: tr('geo.countries_only') },
          { value: 'cities', label: tr('geo.countries_and_cities') },
        ]}
      />
      <p class="hint">{tr('geo.download_size', sizes[detail])}</p>
      <Button busy={sending} onClick={() => void go()}>
        {g.installed ? tr('geo.download_again') : tr('geo.download')}
      </Button>
    </div>
  );
}

/** 表单里用：还没有数据时先下载，有了才显示后面的内容。 */
export function NeedsGeo({ children }: { children: (cities: boolean) => preact.ComponentChildren }) {
  const g = useGeo().data;
  if (!g) return null;
  if (g.installed) return <>{children(g.cities)}</>;
  return (
    <>
      <p class="field">{tr('geo.download_it_first')}</p>
      <Download g={g} />
    </>
  );
}

/** 页面上用：现在是哪一份，以及更新。 */
export function GeoData({ canUpdate }: { canUpdate: boolean }) {
  const g = useGeo().data;
  const [open, setOpen] = useState(false);
  // 换好以后收起来，出了错留着，好看原因和重试。
  const busy = !!g?.busy;
  const failed = !!g?.error;
  useEffect(() => {
    if (!busy && !failed) setOpen(false);
  }, [busy]);
  if (!g) return null;
  return (
    <>
      {g.installed && (
        <Facts
          items={[
            [tr('geo.data_from'), g.built_at.slice(0, 10)],
            [tr('geo.detail'), g.cities ? tr('geo.countries_and_cities') : tr('geo.countries_only')],
            [tr('geo.disk_space'), bytes(g.size)],
          ]}
        />
      )}
      {!canUpdate ? (
        !g.installed && <p class="empty">{tr('geo.not_downloaded_yet')}</p>
      ) : !g.installed || open || g.busy || g.error ? (
        <Download g={g} />
      ) : (
        <p class="field">
          <Button onClick={() => setOpen(true)}>{tr('geo.update_or_change')}</Button>
        </p>
      )}
      <GeoCredit />
    </>
  );
}
