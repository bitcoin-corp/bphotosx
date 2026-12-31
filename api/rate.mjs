// GET /api/rate -> { rate } : the BSV price in US dollars. Asked for here, once every few minutes, because the price
// service turns away busy visitors with an answer browsers can't read.
const URL = 'https://api.whatsonchain.com/v1/bsv/main/exchangerate';

export default async function handler(req, res) {
  if (req.method !== 'GET' && req.method !== 'HEAD') return res.status(405).json({ error: 'GET only' });
  try {
    const r = await fetch(URL, { signal: AbortSignal.timeout(6000) });
    const rate = r.ok ? Number((await r.json())?.rate) : 0;
    if (!(rate > 0 && Number.isFinite(rate))) throw new Error('no rate');
    res.setHeader('Cache-Control', 'public, max-age=60, s-maxage=300, stale-while-revalidate=600, stale-if-error=3600');
    return res.status(200).json({ rate });
  } catch {
    res.setHeader('Cache-Control', 'no-store');
    return res.status(503).json({ error: 'The BSV price isn’t available just now.' });
  }
}
