import jwt from "jsonwebtoken";
import { randomUUID } from "node:crypto";

export type AccessPayload = { sub: string; typ: "access"; jti: string };
export type RefreshPayload = {
  sub: string;
  typ: "refresh";
  jti: string;
  fam: string;
};

function requireEnv(name: string): string {
  const v = process.env[name];
  if (!v) throw new Error(`Missing env ${name}`);
  return v;
}

export function signAccessToken(userId: string): { token: string; jti: string } {
  const jti = randomUUID();
  const secret = requireEnv("JWT_ACCESS_SECRET");
  const ttl = Number(process.env.ACCESS_TOKEN_TTL_SEC ?? 900);
  const token = jwt.sign({ sub: userId, typ: "access", jti }, secret, {
    expiresIn: ttl,
    algorithm: "HS256",
  });
  return { token, jti };
}

export function signRefreshToken(
  userId: string,
  jti: string,
  familyId: string
): string {
  const secret = requireEnv("JWT_REFRESH_SECRET");
  const ttl = Number(process.env.REFRESH_TOKEN_TTL_SEC ?? 60 * 60 * 24 * 7);
  return jwt.sign({ sub: userId, typ: "refresh", jti, fam: familyId }, secret, {
    expiresIn: ttl,
    algorithm: "HS256",
  });
}

export function verifyAccessToken(token: string): AccessPayload {
  const secret = requireEnv("JWT_ACCESS_SECRET");
  const decoded = jwt.verify(token, secret, {
    algorithms: ["HS256"],
  }) as AccessPayload;
  if (decoded.typ !== "access") throw new jwt.JsonWebTokenError("wrong type");
  return decoded;
}

export function verifyRefreshToken(token: string): RefreshPayload {
  const secret = requireEnv("JWT_REFRESH_SECRET");
  const decoded = jwt.verify(token, secret, {
    algorithms: ["HS256"],
  }) as RefreshPayload;
  if (decoded.typ !== "refresh") throw new jwt.JsonWebTokenError("wrong type");
  return decoded;
}
