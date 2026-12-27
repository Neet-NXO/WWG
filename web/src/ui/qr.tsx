import { useMemo } from 'preact/hooks';
import { encode } from 'uqr';

/** 二维码。始终白底黑块，深色外观下手机也扫得出来。 */
export function QrCode({ text, label }: { text: string; label: string }) {
  const { d, size } = useMemo(() => {
    const q = encode(text, { ecc: 'M', border: 3 });
    let path = '';
    q.data.forEach((row, y) => {
      for (let x = 0; x < row.length; x++) {
        if (!row[x]) continue;
        const from = x;
        while (row[x + 1]) x++;
        path += `M${from} ${y}h${x - from + 1}v1H${from}z`;
      }
    });
    return { d: path, size: q.size };
  }, [text]);
  return (
    <svg class="qr" viewBox={`0 0 ${size} ${size}`} role="img" aria-label={label} shape-rendering="crispEdges">
      <path class="qr-back" d={`M0 0h${size}v${size}H0z`} />
      <path class="qr-dots" d={d} />
    </svg>
  );
}
