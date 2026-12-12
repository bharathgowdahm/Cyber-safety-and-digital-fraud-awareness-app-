const { analyze, ADV, level } = require("../lib/engine.js");

module.exports = (req, res) => {
  res.setHeader("Cache-Control", "no-store");
  if (req.method !== "POST") return res.status(405).json({ error: "Use POST with JSON: { \"text\": \"...\" }" });
  const text = String((req.body && req.body.text) || "").trim().slice(0, 5000);
  if (!text) return res.status(400).json({ error: "text is required" });
  const { sc, rs } = analyze(text); // nothing is logged or stored
  const lv = level(sc);
  res.status(200).json({ score: sc, level: lv, reasons: rs, advice: ADV[lv] });
};
