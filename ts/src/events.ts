// Lifecycle events: the kit posts them to the URL in the product's manifest
// (`webhooks`), signed with the product's secret (`accounts webhook-secret
// <product>`). Delivery is at least once — dedupe on event.id; answer 2xx
// only once handled (anything else is retried with backoff).

import { buf, fromHex, utf8 } from "./encoding.js";

export const EventAccountCreated = "account.created";
export const EventMemberAdded = "member.added";
export const EventMemberRoleChanged = "member.role_changed";
/** A member's role in this service changed. */
export const EventMemberProductRoleChanged = "member.product_role_changed";
export const EventMemberRemoved = "member.removed";
export const EventSubscriptionChanged = "subscription.changed";
/** The account's time here is over: delete its data. */
export const EventProductExpired = "product.expired";
/** The account is gone: delete its data. */
export const EventAccountDeleted = "account.deleted";
/** A user changed their name or address (UserData). */
export const EventUserUpdated = "user.updated";

/** Every type the kit sends. */
export const EventTypes = [EventAccountCreated, EventMemberAdded, EventMemberRoleChanged, EventMemberProductRoleChanged,
  EventMemberRemoved, EventSubscriptionChanged, EventProductExpired, EventAccountDeleted, EventUserUpdated] as const;
export type EventType = (typeof EventTypes)[number];

/** SubscriptionData.status while Vanami staff have turned the service off for the account. */
export const StatusSuspended = "suspended";
/** SubscriptionData.status for an account on the free plan. */
export const StatusFree = "free";

/** The header carrying "t=<unix>,v1=<hex hmac-sha256 of "t.body">". */
export const SignatureHeader = "Kit-Signature";
/** How old a signature may be, seconds. */
export const EventTolerance = 300;

export interface KitEvent<T = unknown> {
  id: string;
  type: string;
  product: string;
  created_at: string;
  data: T;
}

export interface MemberData {
  account_id: string;
  user_id: string;
  email: string;
  role: string;
  previous_role?: string;
  /** member.added, when the user has given one. */
  name?: string;
}

/**
 * UserData is the payload of user.updated: the user as they are now, once for
 * each of their accounts that uses the service. The user id never changes; the
 * address can, so do not find users by it.
 */
export interface UserData {
  account_id: string;
  user_id: string;
  email: string;
  /** "" = not given. */
  name: string;
  /** The address they left, when it was the address that changed: for one the service has written down. */
  previous_email?: string;
}

export interface AccountData {
  account_id: string;
  account_name: string;
  user_id: string;
  role: string;
}

export interface SubscriptionData {
  account_id: string;
  product: string;
  plan: string;
  status: string;
  entitled: boolean;
  /** The entitlements that now apply (the plan's while entitled, else the free plan's) — for work done without a user's token. */
  entitlements?: Record<string, number | boolean>;
  current_period_end?: string | null;
  cancel_at_period_end: boolean;
}

/** The data of product.expired. */
export interface ExpiredData {
  account_id: string;
  product: string;
  lapsed_since?: string;
}

/** The data of account.deleted. */
export interface DeletedData {
  account_id: string;
}

/**
 * The service is turned off for the account. Nobody can sign in to it there,
 * and what runs without a signed-in person (API keys, background work) must
 * stop too, until a subscription.changed with another status. The data stays.
 */
export function suspended(d: Pick<SubscriptionData, "status">): boolean {
  return d.status === StatusSuspended;
}

/**
 * The account has the service now, on a plan it pays for, was given or tries,
 * or on the free plan (where `entitled` is false). After product.expired this
 * is what keeps the data; `entitled` alone would delete the data of an account
 * on the free plan whose service was turned on again.
 */
export function active(d: Pick<SubscriptionData, "status" | "entitled">): boolean {
  return !suspended(d) && (d.entitled || d.status === StatusFree);
}

export class KitSignatureError extends Error {
  constructor() {
    super("kit: invalid event signature");
    this.name = "KitSignatureError";
  }
}

/**
 * verifyEvent checks the Kit-Signature header against the raw request body
 * (the exact bytes received — not re-serialised JSON) and decodes the event.
 */
export async function verifyEvent(secret: string, header: string | null | undefined, body: string | Uint8Array,
  nowMs: number = Date.now()): Promise<KitEvent> {
  let ts = "";
  const sigs: string[] = [];
  for (const part of (header ?? "").split(",")) {
    const i = part.indexOf("=");
    if (i < 0) continue;
    const k = part.slice(0, i).trim();
    const v = part.slice(i + 1).trim();
    if (k === "t") ts = v;
    else if (k === "v1") sigs.push(v);
  }
  if (!/^\d+$/.test(ts) || sigs.length === 0) throw new KitSignatureError();
  if (Math.abs(nowMs / 1000 - Number(ts)) > EventTolerance) throw new KitSignatureError();
  const raw = typeof body === "string" ? utf8(body) : body;
  const key = await crypto.subtle.importKey("raw", buf(utf8(secret)), { name: "HMAC", hash: "SHA-256" }, false, ["verify"]);
  const signed = new Uint8Array(ts.length + 1 + raw.length);
  signed.set(utf8(ts + "."), 0);
  signed.set(raw, ts.length + 1);
  let ok = false;
  for (const s of sigs) {
    const got = fromHex(s);
    // subtle.verify compares in constant time.
    if (got && got.length === 32 && (await crypto.subtle.verify("HMAC", key, buf(got), buf(signed)))) ok = true;
  }
  if (!ok) throw new KitSignatureError();
  let ev: KitEvent;
  try {
    ev = JSON.parse(new TextDecoder().decode(raw));
  } catch {
    throw new KitSignatureError();
  }
  if (!ev || typeof ev.id !== "string" || !ev.id || typeof ev.type !== "string" || !ev.type) throw new KitSignatureError();
  return ev;
}
