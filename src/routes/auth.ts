import { Router, type Request } from "express";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import { z } from "zod";
import { prisma } from "../lib/prisma.js";
import { verifyAccessToken } from "../auth/jwt.js";
import {
  AuthError,
  denylistAccessToken,
  issueTokensForUser,
  logoutRefreshToken,
  rotateRefreshToken,
} from "../auth/sessionService.js";
import {
  requireAuth,
  type AuthedRequest,
} from "../middleware/requireAuth.js";

const bodyEmailPassword = z.object({
  email: z.string().email(),
  password: z.string().min(8),
});

const bodyRefresh = z.object({
  refreshToken: z.string().min(10),
});

function clientMeta(req: Request) {
  return {
    ip: req.ip || req.socket.remoteAddress || undefined,
    userAgent: req.headers["user-agent"] ?? undefined,
  };
}

export const authRouter = Router();

authRouter.post("/register", async (req, res) => {
  const parsed = bodyEmailPassword.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.flatten() });
    return;
  }
  const { email, password } = parsed.data;
  const passwordHash = await bcrypt.hash(password, 12);
  try {
    await prisma.user.create({ data: { email, passwordHash } });
  } catch {
    res.status(409).json({ error: "Email already registered" });
    return;
  }
  res.status(201).json({ ok: true });
});

authRouter.post("/login", async (req, res) => {
  const parsed = bodyEmailPassword.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.flatten() });
    return;
  }
  const { email, password } = parsed.data;
  const user = await prisma.user.findUnique({ where: { email } });
  if (!user || !(await bcrypt.compare(password, user.passwordHash))) {
    res.status(401).json({ error: "Invalid credentials" });
    return;
  }
  const tokens = await issueTokensForUser(user.id, clientMeta(req));
  res.json({
    userId: user.id,
    email: user.email,
    ...tokens,
  });
});

authRouter.post("/refresh", async (req, res) => {
  const parsed = bodyRefresh.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.flatten() });
    return;
  }
  try {
    const tokens = await rotateRefreshToken(
      parsed.data.refreshToken,
      clientMeta(req)
    );
    res.json(tokens);
  } catch (e) {
    if (e instanceof AuthError) {
      res.status(e.status).json({ error: e.message });
      return;
    }
    throw e;
  }
});

/**
 * Logout: revoke refresh-token family + optionally denylist current access token.
 * Body: { refreshToken } and optionally Authorization: Bearer <access>.
 */
authRouter.post("/logout", async (req, res) => {
  const parsed = bodyRefresh.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.flatten() });
    return;
  }
  try {
    await logoutRefreshToken(parsed.data.refreshToken);
  } catch (e) {
    if (e instanceof AuthError) {
      res.status(e.status).json({ error: e.message });
      return;
    }
    throw e;
  }

  const header = req.headers.authorization;
  const access =
    header?.startsWith("Bearer ") ? header.slice(7).trim() : undefined;
  if (access) {
    try {
      const payload = verifyAccessToken(access);
      const decoded = jwt.decode(access, { complete: true });
      const expSec =
        decoded &&
        typeof decoded.payload === "object" &&
        decoded.payload !== null &&
        "exp" in decoded.payload &&
        typeof (decoded.payload as { exp?: number }).exp === "number"
          ? (decoded.payload as { exp: number }).exp
          : Math.floor(Date.now() / 1000) + 900;
      await denylistAccessToken(
        payload.jti,
        new Date(expSec * 1000)
      );
    } catch {
      /* access token invalid — refresh-only logout still succeeded */
    }
  }

  res.status(204).send();
});

authRouter.get("/me", requireAuth, async (req: AuthedRequest, res) => {
  const userId = req.userId;
  if (!userId) {
    res.status(401).json({ error: "Unauthorized" });
    return;
  }
  const user = await prisma.user.findUnique({
    where: { id: userId },
    select: { id: true, email: true, createdAt: true },
  });
  if (!user) {
    res.status(404).json({ error: "User not found" });
    return;
  }
  res.json(user);
});
