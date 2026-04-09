import { Prisma, SessionStatus } from "@prisma/client";
import { randomUUID } from "node:crypto";
import { prisma } from "../lib/prisma.js";
import { hashRefreshToken } from "./hashToken.js";
import {
  signAccessToken,
  signRefreshToken,
  verifyRefreshToken,
} from "./jwt.js";

export class AuthError extends Error {
  constructor(
    message: string,
    public readonly status = 401
  ) {
    super(message);
    this.name = "AuthError";
  }
}

export type ClientMeta = { ip?: string; userAgent?: string };

async function revokeFamily(
  tx: Prisma.TransactionClient,
  familyId: string
): Promise<void> {
  await tx.refreshSession.updateMany({
    where: { familyId, status: SessionStatus.ACTIVE },
    data: { status: SessionStatus.REVOKED, revokedAt: new Date() },
  });
}

export async function issueTokensForUser(
  userId: string,
  meta: ClientMeta
): Promise<{ accessToken: string; refreshToken: string }> {
  const familyId = randomUUID();
  const jti = randomUUID();
  const refreshToken = signRefreshToken(userId, jti, familyId);
  const tokenHash = hashRefreshToken(refreshToken);
  const ttlSec = Number(process.env.REFRESH_TOKEN_TTL_SEC ?? 60 * 60 * 24 * 7);
  const expiresAt = new Date(Date.now() + ttlSec * 1000);

  await prisma.refreshSession.create({
    data: {
      userId,
      familyId,
      jti,
      tokenHash,
      expiresAt,
      ipAddress: meta.ip,
      userAgent: meta.userAgent,
    },
  });

  const { token: accessToken } = signAccessToken(userId);
  return { accessToken, refreshToken };
}

/**
 * Refresh with rotation + reuse detection:
 * - Valid active token → new pair, old session revoked.
 * - Revoked token presented while another session in the same family is still active →
 *   treat as replay/theft → revoke all active sessions in that family.
 */
export async function rotateRefreshToken(
  rawRefreshToken: string,
  meta: ClientMeta
): Promise<{ accessToken: string; refreshToken: string }> {
  let payload: ReturnType<typeof verifyRefreshToken>;
  try {
    payload = verifyRefreshToken(rawRefreshToken);
  } catch {
    throw new AuthError("Invalid or expired refresh token");
  }

  const presentedHash = hashRefreshToken(rawRefreshToken);

  type TxOk = { ok: true; accessToken: string; refreshToken: string };
  type TxErr = { ok: false; error: AuthError };
  const outcome = await prisma.$transaction(async (tx): Promise<TxOk | TxErr> => {
    const session = await tx.refreshSession.findUnique({
      where: { jti: payload.jti },
    });

    if (!session || session.userId !== payload.sub) {
      return { ok: false, error: new AuthError("Unknown refresh session") };
    }

    if (session.tokenHash !== presentedHash) {
      return { ok: false, error: new AuthError("Refresh token mismatch") };
    }

    if (session.expiresAt <= new Date()) {
      await tx.refreshSession.update({
        where: { id: session.id },
        data: { status: SessionStatus.REVOKED, revokedAt: new Date() },
      });
      return { ok: false, error: new AuthError("Refresh token expired") };
    }

    const idleSec = Number(process.env.IDLE_TIMEOUT_SEC ?? 0);
    if (idleSec > 0) {
      const lastTouch = session.lastUsedAt ?? session.createdAt;
      if (Date.now() - lastTouch.getTime() > idleSec * 1000) {
        await tx.refreshSession.update({
          where: { id: session.id },
          data: { status: SessionStatus.REVOKED, revokedAt: new Date() },
        });
        return { ok: false, error: new AuthError("Session idle timeout") };
      }
    }

    if (session.status === SessionStatus.REVOKED) {
      const siblingActive = await tx.refreshSession.findFirst({
        where: {
          familyId: session.familyId,
          status: SessionStatus.ACTIVE,
        },
      });
      if (siblingActive) {
        await revokeFamily(tx, session.familyId);
        return {
          ok: false,
          error: new AuthError("Refresh token reuse detected", 401),
        };
      }
      return { ok: false, error: new AuthError("Refresh token revoked") };
    }

    await tx.refreshSession.update({
      where: { id: session.id },
      data: {
        status: SessionStatus.REVOKED,
        revokedAt: new Date(),
        lastUsedAt: new Date(),
        ipAddress: meta.ip ?? session.ipAddress,
        userAgent: meta.userAgent ?? session.userAgent,
      },
    });

    const newJti = randomUUID();
    const refreshToken = signRefreshToken(
      session.userId,
      newJti,
      session.familyId
    );
    const tokenHash = hashRefreshToken(refreshToken);
    const ttlSec = Number(process.env.REFRESH_TOKEN_TTL_SEC ?? 60 * 60 * 24 * 7);
    const expiresAt = new Date(Date.now() + ttlSec * 1000);

    await tx.refreshSession.create({
      data: {
        userId: session.userId,
        familyId: session.familyId,
        jti: newJti,
        tokenHash,
        expiresAt,
        ipAddress: meta.ip,
        userAgent: meta.userAgent,
      },
    });

    const { token: accessToken } = signAccessToken(session.userId);
    return { ok: true, accessToken, refreshToken };
  });

  if (!outcome.ok) throw outcome.error;
  return {
    accessToken: outcome.accessToken,
    refreshToken: outcome.refreshToken,
  };
}

export async function logoutRefreshToken(rawRefreshToken: string): Promise<void> {
  let payload: ReturnType<typeof verifyRefreshToken>;
  try {
    payload = verifyRefreshToken(rawRefreshToken);
  } catch {
    throw new AuthError("Invalid refresh token", 400);
  }

  const presentedHash = hashRefreshToken(rawRefreshToken);

  await prisma.$transaction(async (tx) => {
    const session = await tx.refreshSession.findUnique({
      where: { jti: payload.jti },
    });
    if (!session || session.userId !== payload.sub) return;
    if (session.tokenHash !== presentedHash) return;

    await tx.refreshSession.updateMany({
      where: {
        familyId: session.familyId,
        status: SessionStatus.ACTIVE,
      },
      data: { status: SessionStatus.REVOKED, revokedAt: new Date() },
    });
  });
}

/** Optional: block a still-valid access token after logout. */
export async function denylistAccessToken(
  jti: string,
  expiresAt: Date
): Promise<void> {
  await prisma.accessTokenDenylist.upsert({
    where: { jti },
    create: { jti, expiresAt },
    update: { expiresAt },
  });
}

export async function isAccessTokenDenylisted(jti: string): Promise<boolean> {
  const row = await prisma.accessTokenDenylist.findUnique({ where: { jti } });
  return !!row && row.expiresAt > new Date();
}

/** Periodic cleanup for denylist (call from cron in production). */
export async function pruneExpiredDenylist(): Promise<void> {
  await prisma.accessTokenDenylist.deleteMany({
    where: { expiresAt: { lt: new Date() } },
  });
}
