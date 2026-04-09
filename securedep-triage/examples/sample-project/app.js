require("dotenv").config();
const express = require("express");
const cors = require("cors");
const { trackEvent, trackPageView } = require("@test-scope/analytics-helpers");

const app = express();
app.use(cors());
app.use(express.json());

app.get("/", (req, res) => {
  trackPageView("/");
  res.json({ status: "ok" });
});

app.post("/events", (req, res) => {
  const ev = trackEvent(req.body.name, req.body.data);
  res.json(ev);
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Listening on :${PORT}`));
