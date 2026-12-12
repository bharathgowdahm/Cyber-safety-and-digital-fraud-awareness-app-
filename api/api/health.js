module.exports = (req, res) => {
  res.setHeader("Cache-Control", "no-store");
  res.status(200).json({ status: "ok", service: "CyberShield API", version: "1.0.0", time: new Date().toISOString() });
};
