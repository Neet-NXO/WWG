import { useMemo } from 'preact/hooks';
import { useQuery } from '../api/query.ts';
import { useSession } from '../session.tsx';
import type { PickItem } from './form.tsx';
import { lang } from '../lib/i18n.ts';

const regions = new Intl.DisplayNames([lang], { type: 'region' });

export function countryName(code: string): string {
  try {
    return regions.of(code) ?? code;
  } catch {
    return code;
  }
}

/** 控制器认识的国家和地区。控制器还不会按地区判断时是空的。 */
export function useCountries(): PickItem[] {
  const { has } = useSession();
  const q = useQuery<{ country_code: string }[]>(has('geo_check') ? '/api/locations/countries' : null);
  return useMemo(
    () =>
      (q.data ?? [])
        .map(({ country_code: code }) => ({ id: code, label: countryName(code), note: code }))
        .sort((a, b) => a.label.localeCompare(b.label, lang)),
    [q.data],
  );
}
