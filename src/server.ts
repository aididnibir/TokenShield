import "dotenv/config";
import express from "express";
import rateLimit from "express-rate-limit";
import { authRouter } from "./routes/auth.js";
import { requireAuth, type AuthedRequest } from "./middleware/requireAuth.js";
import { pruneExpiredDenylist } from "./auth/sessionService.js";

const app = express();
app.use(express.json({ limit: "32kb" }));

const refreshLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 30,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: "Too many refresh attempts" },
});

app.use("/auth/refresh", refreshLimiter);
app.use("/auth", authRouter);
app.get("/protected", requireAuth, (req, res) => {
  const r = req as AuthedRequest;
  res.json({ ok: true, userId: r.userId });
});

setInterval(() => {
  pruneExpiredDenylist().catch(() => {});
}, 60 * 60 * 1000);

const port = Number(process.env.PORT ?? 3000);
app.listen(port, () => {
  console.log(`Auth API listening on http://127.0.0.1:${port}`);
});
