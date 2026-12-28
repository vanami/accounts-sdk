// The test every service that uses Vanami accounts runs in its own CI: the
// same checks as the Go SDK's kittest. It delivers events signed as the kit
// signs them to the service's real route, and looks at what became of the
// service's data, not at what the service answered.
//
//   for (const c of conformance({ product, secret, events: POST, seed, ... })) test(c.name, c.run);
//
// A check the service has no use for is named in `without`, with the reason.
// One it neither supports nor names there fails.

import { buf, utf8 } from "./encoding.js";
import { EventTypes, SignatureHeader, StatusFree, StatusSuspended, type KitEvent } from "./events.js";

export interface Org {
  accountId: string;
  userId: string;
  email: string;
}

type Maybe<T> = T | Promise<T>;

/** The service under test. The hooks look at and act on its real storage and code. */
export interface Service {
  /** Its product key in the kit. */
  product: string;
  /** The secret `events` checks signatures with. */
  secret: string;
  /** What answers at the manifest's `webhooks` URL. */
  events: (req: Request) => Maybe<Response>;
  /** Makes the service hold data for the organisation, as after its owner has worked in it. */
  seed?: (o: Org) => Maybe<unknown>;
  /** Does the service still hold any of it? */
  hasData?: (accountId: string) => Maybe<boolean>;
  /** Runs what the service does later (jobs, deletions with a grace period) as if the time were `at`. */
  settle?: (at: Date) => Maybe<unknown>;
  /** Does something that needs no signed-in person (an API key, background work); did the service do it? */
  works?: (accountId: string) => Maybe<boolean>;
  /** The plan the service keeps for the organisation. */
  plan?: (accountId: string) => Maybe<string>;
  /** Makes the service's storage fail until the answer is called. */
  break?: () => Maybe<() => Maybe<unknown>>;
  /** Two of the service's plan keys (default "pro", "business"), and what they carry. */
  plans?: [string, string];
  entitlements?: Record<string, number | boolean>;
  /** Checks the service has no use for, and why. */
  without?: Partial<Record<CheckName, string>>;
}

export interface Check {
  name: string;
  run: () => Promise<void>;
}

type Hook = "seed" | "hasData" | "settle" | "works" | "plan" | "break";
type Full = Service & Required<Pick<Service, Hook | "plans">>;

/** Signs body as the kit does: the Kit-Signature header. */
export async function sign(secret: string, at: Date, body: string): Promise<string> {
  const ts = String(Math.floor(at.getTime() / 1000));
  const key = await crypto.subtle.importKey("raw", buf(utf8(secret)), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", key, buf(utf8(`${ts}.${body}`))));
  return `t=${ts},v1=${[...mac].map((b) => b.toString(16).padStart(2, "0")).join("")}`;
}

const minute = 60_000;
/** Past any grace period a service may have for deleting. */
const later = 400 * 24 * 60 * minute;

const ago = (ms: number) => new Date(Date.now() - ms);

function must(ok: boolean, message: string): asserts ok {
  if (!ok) throw new Error(`kit conformance: ${message}`);
}

function newOrg(): Org {
  const userId = crypto.randomUUID();
  return { accountId: crypto.randomUUID(), userId, email: `owner-${userId.slice(0, 8)}@example.com` };
}

function event(s: Service, type: string, at: Date, data: unknown): KitEvent {
  return { id: crypto.randomUUID(), type, product: s.product, created_at: at.toISOString(), data };
}

const deletedEvent = (s: Service, o: Org, at: Date) => event(s, "account.deleted", at, { account_id: o.accountId });
const expiredEvent = (s: Service, o: Org, at: Date) =>
  event(s, "product.expired", at, { account_id: o.accountId, product: s.product, lapsed_since: ago(90 * 24 * 60 * minute).toISOString() });
// The kit sends the free plan's entitlements also with "canceled" and
// "suspended", so they are not what tells whether the account is active.
const planEvent = (s: Service, o: Org, at: Date, plan: string, status: string, entitled: boolean) =>
  event(s, "subscription.changed", at, { account_id: o.accountId, product: s.product, plan, status, entitled,
    entitlements: s.entitlements ?? {}, cancel_at_period_end: false });

async function post(s: Service, ev: KitEvent, secret = s.secret, signedAt = new Date()): Promise<number> {
  const body = JSON.stringify(ev);
  const res = await s.events(new Request("https://service.test/kit/events", { method: "POST", body,
    headers: { "Content-Type": "application/json", [SignatureHeader]: await sign(secret, signedAt, body) } }));
  return res.status;
}

const is = (status: number, hundred: number) => Math.floor(status / 100) === hundred;

async function deliver(s: Service, ev: KitEvent): Promise<void> {
  const status = await post(s, ev);
  must(is(status, 2), `${ev.type} was answered ${status}: the kit would deliver it again and again`);
}

async function seeded(s: Full): Promise<Org> {
  const o = newOrg();
  await s.seed(o);
  if (s.hasData as unknown) must(await s.hasData(o.accountId), "seed left nothing that hasData sees, so the checks would prove nothing");
  return o;
}

async function gone(s: Full, o: Org, after: string): Promise<void> {
  await s.settle(new Date(Date.now() + later));
  must(!(await s.hasData(o.accountId)), `the organisation's data is still there after ${after}`);
}

async function keeps(s: Full, plan: string, status: string, entitled: boolean, why: string): Promise<void> {
  const o = await seeded(s);
  await deliver(s, expiredEvent(s, o, ago(minute)));
  if (!(await s.hasData(o.accountId))) return; // deleted at once: nothing left to keep
  await deliver(s, planEvent(s, o, new Date(), plan, status, entitled));
  await s.settle(new Date(Date.now() + later));
  must(await s.hasData(o.accountId), `the data was deleted although the organisation ${why}`);
}

const data: Hook[] = ["seed", "hasData", "settle"];

const checks = {
  "refuses-forged-events": { needs: [] as Hook[], run: async (s: Full) => {
    const o = newOrg();
    for (const [name, status] of [
      ["another secret", await post(s, deletedEvent(s, o, new Date()), s.secret + "x")],
      ["a signature from 1h ago", await post(s, deletedEvent(s, o, new Date()), s.secret, ago(60 * minute))],
    ] as const) must(is(status, 4), `an event with ${name} was answered ${status}, not refused`);
  } },
  "answers-every-event": { needs: [] as Hook[], run: async (s: Full) => {
    const o = (s.seed as unknown) ? await seeded(s) : newOrg();
    const now = new Date();
    const member = { account_id: o.accountId, user_id: o.userId, email: o.email, role: "owner", previous_role: "admin", product_role: "", account_name: "Example AB" };
    for (const type of EventTypes) {
      const ev = type === "subscription.changed" ? planEvent(s, o, now, s.plans[0], "canceled", false)
        : type === "product.expired" ? expiredEvent(s, o, now)
        : type === "account.deleted" ? deletedEvent(s, o, now) : event(s, type, now, member);
      await deliver(s, ev);
      await deliver(s, ev); // delivery is at least once
    }
    await deliver(s, event(s, "something.new", now, { account_id: o.accountId }));
    await deliver(s, deletedEvent(s, newOrg(), now)); // one the service has never seen
  } },
  "deletes-when-the-account-is-deleted": { needs: data, run: async (s: Full) => {
    const o = await seeded(s), other = await seeded(s);
    const ev = deletedEvent(s, o, new Date());
    await deliver(s, ev);
    await deliver(s, ev);
    await gone(s, o, "account.deleted");
    must(await s.hasData(other.accountId), "another organisation's data went too");
  } },
  "a-late-event-does-not-undo-a-deletion": { needs: data, run: async (s: Full) => {
    const o = await seeded(s);
    await deliver(s, deletedEvent(s, o, new Date()));
    await deliver(s, planEvent(s, o, ago(minute), s.plans[0], "active", true)); // sent before, delivered after
    await gone(s, o, "account.deleted and an older subscription.changed");
  } },
  "deletes-when-the-product-expires": { needs: data, run: async (s: Full) => {
    const o = await seeded(s), other = await seeded(s);
    await deliver(s, expiredEvent(s, o, new Date()));
    await gone(s, o, "product.expired");
    must(await s.hasData(other.accountId), "another organisation's data went too");
  } },
  "an-ended-plan-does-not-undo-the-expiry": { needs: data, run: async (s: Full) => {
    const o = await seeded(s);
    await deliver(s, expiredEvent(s, o, ago(minute)));
    await deliver(s, planEvent(s, o, new Date(), s.plans[0], "canceled", false));
    await gone(s, o, "product.expired and a plan that ended");
  } },
  "a-new-plan-keeps-the-data": { needs: data, run: (s: Full) => keeps(s, s.plans[0], "active", true, "has a plan again") },
  // The free plan is not "entitled": see active() in events.ts.
  "turned-on-again-keeps-the-data": { needs: data, run: (s: Full) => keeps(s, "free", StatusFree, false, "has the service again, on the free plan") },
  "stops-while-turned-off": { needs: ["seed", "hasData", "works"] as Hook[], run: async (s: Full) => {
    const o = await seeded(s), other = await seeded(s);
    await deliver(s, planEvent(s, o, ago(3 * minute), s.plans[0], "active", true));
    await deliver(s, planEvent(s, other, ago(3 * minute), s.plans[0], "active", true));
    must(await s.works(o.accountId), "works answers false for an organisation with a plan, so the check would prove nothing");
    await deliver(s, planEvent(s, o, ago(2 * minute), "", StatusSuspended, false));
    must(!(await s.works(o.accountId)), "the service still works for an organisation it is turned off for");
    must(await s.works(other.accountId), "another organisation was turned off too");
    must(await s.hasData(o.accountId), "turning the service off deleted the data");
    await deliver(s, planEvent(s, o, ago(minute), s.plans[0], "active", true));
    must(await s.works(o.accountId), "the service does not work after it was turned on again");
  } },
  "keeps-the-newest-plan": { needs: ["seed", "plan"] as Hook[], run: async (s: Full) => {
    const o = await seeded(s);
    await deliver(s, planEvent(s, o, ago(2 * minute), s.plans[0], "active", true));
    let got = await s.plan(o.accountId);
    must(got === s.plans[0], `the plan is "${got}", want "${s.plans[0]}"`);
    await deliver(s, planEvent(s, o, new Date(), s.plans[1], "active", true));
    await deliver(s, planEvent(s, o, ago(minute), s.plans[0], "active", true)); // late
    got = await s.plan(o.accountId);
    must(got === s.plans[1], `a late event set the plan to "${got}", want "${s.plans[1]}"`);
  } },
  "takes-a-failed-event-again": { needs: ["seed", "plan", "break"] as Hook[], run: async (s: Full) => {
    const o = await seeded(s);
    await deliver(s, planEvent(s, o, ago(minute), s.plans[0], "active", true));
    const ev = planEvent(s, o, new Date(), s.plans[1], "active", true);
    const restore = await s.break();
    let status: number;
    try {
      status = await post(s, ev);
    } finally {
      await restore();
    }
    must(!is(status, 2), `the service could not save the event and answered ${status}, so the kit never sends it again`);
    await deliver(s, ev);
    const got = await s.plan(o.accountId);
    must(got === s.plans[1], `the event delivered again was dropped: the plan is "${got}", want "${s.plans[1]}"`);
  } },
};

export type CheckName = keyof typeof checks;

/** The names of the checks. */
export const checkNames = Object.keys(checks) as CheckName[];

/** What stops a service from being fully tested. */
export function problems(s: Service): string[] {
  const out: string[] = [];
  for (const name of checkNames) {
    const why = s.without?.[name];
    if (why !== undefined) {
      if (!why.trim()) out.push(`${name} is left out without a reason`);
      continue;
    }
    const missing = checks[name].needs.filter((h) => !s[h]);
    if (missing.length) out.push(`${name} needs ${missing.join(", ")}, or a reason in without`);
  }
  for (const name of Object.keys(s.without ?? {}))
    if (!(name in checks)) out.push(`without names "${name}", which is no check`);
  return out;
}

/** The checks to run, one test each. The first fails when something is undecided. */
export function conformance(service: Service): Check[] {
  const s = { plans: ["pro", "business"], ...service } as Full;
  return [
    { name: "every check is decided", run: async () => {
      const p = problems(service);
      must(p.length === 0, p.join("; "));
    } },
    ...checkNames
      .filter((name) => service.without?.[name] === undefined && checks[name].needs.every((h) => service[h]))
      .map((name) => ({ name, run: () => checks[name].run(s) })),
  ];
}
