const CERT = /-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g;
const lf = (s: string) => s.replace(/\r\n/g, '\n');

/**
 * 把文本框里的内容分成一份份 CA 证书。原来就有、没有改动的照原文交回，可以是几张证书放在一份里：
 * 服务端按原文认 CA，差一个换行就要所有设备重新证明，这期间会断开。
 */
export function splitCas(text: string, was: string[] = []): string[] {
  let rest = lf(text);
  const kept = was.filter((w) => {
    const body = lf(w).trim();
    const at = rest.indexOf(body);
    if (!body || at < 0) return false;
    rest = rest.slice(0, at) + rest.slice(at + body.length);
    return true;
  });
  return [...kept, ...(rest.match(CERT) ?? [])];
}

export const hasPrivateKey = (text: string) => /-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(text);
