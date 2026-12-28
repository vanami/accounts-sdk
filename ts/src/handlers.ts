// What a service does about each event the kit sends. Every one is decided:
// the type requires all of them, so an event a new SDK adds stops the build
// until someone has said what to do about it.

import { KitSignatureError, SignatureHeader, verifyEvent, type EventType, type KitEvent, EventTypes } from "./events.js";

/** This SDK's version; the kit shows it for each service. */
export const Version = "0.6.0";
/** Tells the kit what became of an event: "handled", "ignored; why=…" or "unknown". */
export const OutcomeHeader = "Kit-Event-Outcome";
/** Names the SDK and its version. */
export const SDKHeader = "Kit-SDK";

/** Handles one event. Throwing makes the kit deliver it again. */
export type EventFunc = (ev: KitEvent) => unknown;

export interface Ignored {
  readonly ignored: string;
}

/** The service needs nothing done, and why. The kit's staff pages show the reason. */
export function ignore(why: string): Ignored {
  return { ignored: why.trim() };
}

export type Handlers = Record<EventType, EventFunc | Ignored>;

export class Events {
  readonly #by: Handlers;

  constructor(handlers: Handlers) {
    const missing = EventTypes.filter((t) => {
      const h = handlers[t] as EventFunc | Ignored | undefined;
      return !h || (typeof h !== "function" && !h.ignored);
    });
    if (missing.length) throw new Error(`kit: no reaction to ${missing.join(", ")}: give a function, or ignore() with the reason`);
    this.#by = handlers;
  }

  /** Runs the event's reaction; the answer belongs in OutcomeHeader. */
  async apply(ev: KitEvent): Promise<string> {
    if (!(EventTypes as readonly string[]).includes(ev.type)) return "unknown";
    const h = this.#by[ev.type as EventType];
    if (typeof h !== "function") return `ignored; why=${encodeURIComponent(h.ignored)}`;
    await h(ev);
    return "handled";
  }

  /**
   * The route at the manifest's `webhooks` URL: 204 when handled, 400 for a
   * bad signature, 500 when a handler throws (the kit delivers it again).
   * onError sees what a handler threw.
   */
  async handle(secret: string, req: Request, onError?: (err: unknown, ev: KitEvent) => unknown): Promise<Response> {
    const headers = new Headers({ [SDKHeader]: `ts/${Version}` });
    let ev: KitEvent;
    try {
      ev = await verifyEvent(secret, req.headers.get(SignatureHeader), new Uint8Array(await req.arrayBuffer()));
    } catch (e) {
      if (!(e instanceof KitSignatureError)) throw e;
      return new Response(e.message, { status: 400, headers });
    }
    try {
      headers.set(OutcomeHeader, await this.apply(ev));
    } catch (e) {
      await onError?.(e, ev);
      return new Response("event not handled", { status: 500, headers });
    }
    return new Response(null, { status: 204, headers });
  }
}
