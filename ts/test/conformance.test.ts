import { test } from "node:test";
import assert from "node:assert/strict";
import { conformance, problems, type Service } from "../src/conformance.js";
import { active, Events, EventTypes, ignore, OutcomeHeader, SDKHeader, suspended, Version, verifyEvent, type Handlers, type SubscriptionData } from "../src/index.js";
import { sign } from "../src/conformance.js";
import { readFileSync } from "node:fs";

type OrgState = { data: boolean; plan: string; planAt: string; off: boolean; deleted: boolean; purgeFrom: number };

/** A small service with everything a service needs, or one fault. */
function example(fault = ""): Service {
  const orgs = new Map<string, OrgState>();
  const seen = new Set<string>();
  let broken = false;
  const purge = () => Date.now() + 14 * 86_400_000;
  const secret = "s3cret";
  const on = (f: (o: OrgState, d: SubscriptionData, at: string) => void) => (ev: { id: string; data: unknown; created_at: string }) => {
    if (seen.has(ev.id)) return;
    if (fault === "marks before it saves") seen.add(ev.id);
    if (broken) {
      if (fault === "hides a failure") return;
      throw new Error("storage is down");
    }
    const d = ev.data as SubscriptionData;
    const o = orgs.get(d.account_id);
    if (o) f(o, d, ev.created_at);
    seen.add(ev.id);
  };
  const events = new Events({
    "account.created": ignore("made at the first sign-in"), "member.added": ignore("in the token"),
    "user.updated": ignore("keeps no address"),
    "member.role_changed": ignore("in the token"), "member.product_role_changed": ignore("in the token"), "member.removed": ignore("in the token"),
    "account.deleted": on((o) => {
      if (fault === "keeps data of a deleted account") return;
      o.deleted = true;
      o.purgeFrom = purge();
      if (fault === "deletes everyone") for (const x of orgs.values()) x.purgeFrom = Date.now();
    }),
    "product.expired": on((o) => { if (fault !== "keeps data of an expired product") o.purgeFrom = purge(); }),
    "subscription.changed": on((o, d, at) => {
      if (at < o.planAt && fault !== "takes late events") return;
      if (fault !== "ignores being turned off") o.off = suspended(d);
      if (suspended(d) && fault === "deletes when turned off") o.data = false;
      o.plan = d.plan;
      o.planAt = at;
      if ((((active(d) && (d.entitled || fault !== "forgets the free plan")) || fault === "any plan event keeps the data") && !o.deleted && fault !== "deletes in spite of a new plan") ||
        fault === "a late event undoes a deletion") o.purgeFrom = Infinity;
    }),
  });
  return {
    product: "example", secret,
    events: async (req) => {
      if (fault === "checks no signature") return new Response(null, { status: 204 });
      const res = await events.handle(secret, req);
      return fault === "refuses unknown types" && res.headers.get(OutcomeHeader) === "unknown" ? new Response(null, { status: 400 }) : res;
    },
    seed: (o) => orgs.set(o.accountId, { data: true, plan: "", planAt: "", off: false, deleted: false, purgeFrom: Infinity }),
    hasData: (id) => orgs.get(id)?.data ?? false,
    settle: (at) => { for (const o of orgs.values()) if (at.getTime() >= o.purgeFrom) o.data = false; },
    works: (id) => { const o = orgs.get(id); return !!o && o.data && !o.off; },
    plan: (id) => orgs.get(id)!.plan,
    break: () => { broken = true; return () => { broken = false; }; },
  };
}

for (const c of conformance(example())) test(`a correct service: ${c.name}`, c.run);

async function failing(s: Service): Promise<string[]> {
  const out: string[] = [];
  for (const c of conformance(s)) await c.run().catch(() => out.push(c.name));
  return out;
}

// The same faults and answers as the Go SDK's kittest.
test("every fault is found by the check that is about it", async () => {
  const faults: Record<string, string[]> = {
    "refuses unknown types": ["answers-every-event"],
    "keeps data of a deleted account": ["deletes-when-the-account-is-deleted", "a-late-event-does-not-undo-a-deletion"],
    "deletes everyone": ["deletes-when-the-account-is-deleted"],
    "a late event undoes a deletion": ["a-late-event-does-not-undo-a-deletion", "an-ended-plan-does-not-undo-the-expiry"],
    "keeps data of an expired product": ["deletes-when-the-product-expires", "an-ended-plan-does-not-undo-the-expiry"],
    "any plan event keeps the data": ["an-ended-plan-does-not-undo-the-expiry"],
    "deletes in spite of a new plan": ["a-new-plan-keeps-the-data", "turned-on-again-keeps-the-data"],
    "forgets the free plan": ["turned-on-again-keeps-the-data"],
    "ignores being turned off": ["stops-while-turned-off"],
    "deletes when turned off": ["stops-while-turned-off"],
    "takes late events": ["keeps-the-newest-plan"],
    "marks before it saves": ["takes-a-failed-event-again"],
    "hides a failure": ["takes-a-failed-event-again"],
  };
  for (const [fault, want] of Object.entries(faults)) assert.deepEqual(await failing(example(fault)), want, fault);
  assert.ok((await failing(example("checks no signature"))).includes("refuses-forged-events"));
});

test("nothing is left out silently", async () => {
  const { works, ...s } = example();
  assert.ok(works);
  assert.deepEqual(problems(s), ["stops-while-turned-off needs works, or a reason in without"]);
  assert.deepEqual(await failing(s), ["every check is decided"]);
  assert.deepEqual(problems({ ...s, without: { "stops-while-turned-off": " " } }), ["stops-while-turned-off is left out without a reason"]);
  assert.deepEqual(problems({ ...s, without: { "stops-while-turned-off": "nothing runs without a signed-in person" } }), []);
  assert.equal(problems({ ...example(), without: { nope: "x" } as object }).length, 1);
});

test("the checks are the Go SDK's", () => {
  const go = readFileSync(new URL("../../../go/kittest/kittest.go", import.meta.url), "utf8");
  const names = [...go.matchAll(/^\t\{"([a-z-]+)", hooks\(/gm)].map((m) => m[1]);
  assert.deepEqual(conformance(example()).slice(1).map((c) => c.name), names);
  assert.ok(readFileSync(new URL("../../../go/kit/handlers.go", import.meta.url), "utf8").includes(`Version = "${Version}"`));
  assert.equal(JSON.parse(readFileSync(new URL("../../package.json", import.meta.url), "utf8")).version, Version);
});

test("every event needs a reaction, and the kit hears the outcome", async () => {
  const all = Object.fromEntries(EventTypes.map((t) => [t, ignore("not needed å")])) as unknown as Handlers;
  assert.throws(() => new Events({ ...all, "member.added": ignore(" ") }), /no reaction to member\.added:/);
  let fail = false;
  const events = new Events({ ...all, "account.deleted": () => { if (fail) throw new Error("x"); } });
  const send = async (type: string) => {
    const body = JSON.stringify({ id: "e1", type, product: "p", created_at: "", data: {} });
    const signature = await sign("s", new Date(), body);
    assert.equal((await verifyEvent("s", signature, body)).type, type);
    const res = await events.handle("s", new Request("https://x.test", { method: "POST", body, headers: { "Kit-Signature": signature } }));
    assert.equal(res.headers.get(SDKHeader), `ts/${Version}`);
    return [res.status, res.headers.get(OutcomeHeader)];
  };
  assert.deepEqual(await send("account.deleted"), [204, "handled"]);
  assert.deepEqual(await send("member.added"), [204, "ignored; why=not%20needed%20%C3%A5"]);
  assert.deepEqual(await send("new.type"), [204, "unknown"]);
  fail = true;
  assert.deepEqual(await send("account.deleted"), [500, null]);
});
