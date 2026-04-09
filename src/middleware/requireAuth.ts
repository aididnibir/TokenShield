import type { Request, Response, NextFunction } from "express";
import jwt from "jsonwebtoken";
import { verifyAccessToken } from "../auth/jwt.js";
import { isAccessTokenDenylisted } from "../auth/sessionService.js";

export type AuthedRequest = Request & { userId?: string };

export async function requireAuth(
  req: AuthedRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  const header = req.headers.authorization;
  const token =
    header?.startsWith("Bearer ") ? header.slice(7).trim() : undefined;
  if (!token) {
    res.status(401).json({ error: "Missing bearer token" });
    return;
  }

  try {
    const payload = verifyAccessToken(token);
    if (await isAccessTokenDenylisted(payload.jti)) {
      res.status(401).json({ error: "Access token revoked" });
      return;
    }
    req.userId = payload.sub;
    next();
  } catch (e) {
    if (e instanceof jwt.TokenExpiredError) {
      res.status(401).json({ error: "Access token expired" });
      return;
    }
    res.status(401).json({ error: "Invalid access token" });
  }
}
