import { createHash } from "node:crypto";

/** Store only a one-way hash of refresh JWTs in the database. */
export function hashRefreshToken(rawToken: string): string {
  return createHash("sha256").update(rawToken, "utf8").digest("hex");
}
