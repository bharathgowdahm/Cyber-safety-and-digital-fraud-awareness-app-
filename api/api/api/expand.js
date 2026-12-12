// Follows redirects of a link (e.g. bit.ly) on the server so the user can see the real destination.
const dns = require("dns").promises, net = require("net");
const { analyze, level } = require("../lib/engine.js");

const isPrivate = (ip) => net.isIPv4(ip)
  ? /^(0\.|10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)/.test(ip)
  : /^(::1?$|f[cd]|fe80|::ffff:)/i.test(ip);

// SSRF guard: only public http(s) hosts on standard ports are allowed
async function check(u) {
  const x = new URL(u);
  if (!/^https?:$/.test(x.protocol)) throw new Error("Only http and https links are allowed");
  if (x.port && !["80", "443"].includes(x.port)) throw new Error("This port is not allowed");
  const addrs = await dns.lookup(x.hostname, { all: true });
  if (!addrs.length || addrs.some((a) => isPrivate(a.address))) throw new Error("This address is not allowed");
  return x.href;
}

module.exports = async (req, res) => {
  res.setHeader("Cache-Control", "no-store");
  try {
    let cur = await check(String(req.query.url || ""));
    const chain = [];
    for (let i = 0; i < 6; i++) {
      const r = await fetch(cur, { redirect: "manual", signal: AbortSignal.timeout(4000), headers: { "user-agent": "CyberShieldBot/1.0" } });
      chain.push({ url: cur, status: r.status });
      if (r.body) r.body.cancel().catch(() => {});
      const loc = r.headers.get("location");
      if (r.status >= 300 && r.status < 400 && loc) cur = await check(new URL(loc, cur).href);
      else break;
    }
    const { sc, rs } = analyze(cur);
    res.status(200).json({ chain, final: cur, hops: chain.length - 1, risk: { score: sc, level: level(sc), reasons: rs } });
  } catch (e) {
    res.status(400).json({ error: e.name === "TimeoutError" ? "The link took too long to respond" : e.message || "Could not follow the link" });
  }
};
