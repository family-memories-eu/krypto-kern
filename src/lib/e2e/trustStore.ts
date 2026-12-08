// =============================================================================
// Trust store — whose account key do I believe? (docs/e2e-design.md §5.4)
//
// Trust On First Use: the first public key seen for a person is accepted. After
// that, a DIFFERENT key for the same person is never adopted silently. It is
// parked as `pendingChange` and the person shows "safety code changed" until a
// human confirms (`acceptChange`) — that is the one place an actively malicious
// server (design A3) would try to slip in its own key, so it is the one place
// a human has to say yes.
//
// Pure data + functions. Persistence (encrypted with the device storage key)
// lives in deviceStore.ts.
// =============================================================================

import { fromB64url, toB64url } from "./bytes";
import { fingerprint, verifySelf, type PublicAccountKey } from "./identity";

export type TrustedKey = {
  identityId: string;
  x25519Pub: string; // base64url
  edPk: string; // base64url
  fingerprint: string;
};

/**
 * How this device came to trust the key (P1, security review 17.10.2026):
 *   confirmed — a human said yes on one of my devices;
 *   vouched   — someone who holds the scope's current key confirmed it (0148);
 *   tofu      — taken on first use by a newcomer device, with nothing to compare.
 * Absent: an entry from before 17.10.2026 — kept as trusted (decision P1-1).
 * A "tofu" entry opens envelopes, but never earns a silent release or counts
 * as a voucher (S-18).
 */
export type TrustOrigin = "confirmed" | "vouched" | "tofu";

export type TrustEntry = TrustedKey & {
  firstSeen: string; // ISO
  origin?: TrustOrigin;
  /**
   * Where a first-use key was taken (P11-7, 02.12.2026): `scope:scopeId` of a
   * key envelope (tofuScopeOf), or ROW_TOFU for a signed row. It opens envelopes
   * only there — else a scope the device never held could bring in a server-made
   * person whose "new version" another scope would then take. Absent on a
   * "tofu" entry from before: valid everywhere, as it was.
   */
  tofuScopes?: string[];
  /** Safety code compared in person (design §5.5). */
  verified: boolean;
  /** A different key the server presented, awaiting a human decision. */
  pendingChange?: TrustedKey & { seen: string };
  /** Fingerprints this person used before (for "key changed on …" display). */
  previous: string[];
};

/**
 * `seqs` (R6-1, sixth round): per „interview:chooser“ the highest trustee
 * choice number my devices have seen signed — a property of me, not of one
 * device, so it travels with the signed sync and only ever grows.
 */
export type TrustStore = {
  version: 1;
  entries: Record<string, TrustEntry>;
  seqs?: Record<string, number>;
  /**
   * P10-1 (tenth round): per private answer, the origin signature one of my devices
   * pinned once its first key matched (M-2) — so my FRESH device, to which a server
   * shows a forged origin and hides my own first envelope, knows the real one.
   * `CONFLICT` once two of my devices pinned different origins: then neither counts.
   */
  origins?: Record<string, string>;
  /**
   * §28 (point 4): per interview, the guest a human confirmed on one of my devices as
   * THIS interview's guest (H4: card on her signed guest invitation, or a safety code
   * compared as guest) — so my other devices know her too. `at`: when it was set;
   * two of my devices that disagree keep the later human decision.
   */
  guests?: Record<string, KnownGuest>;
  /**
   * P14-2: per private answer, the family one of my devices saw its interview belong to while
   * the interview was visible (noted when the origin is pinned, or when a released answer's
   * interview is first read). Only this family's rule may follow once the interview is gone —
   * never `stories.family_id` alone. `CONFLICT` once two of my devices noted different ones.
   */
  answerFamilies?: Record<string, string>;
  /**
   * §29 (P9-5 follow-up, 05.12.2026): per „interview:chooser“ the trustee choice one of my
   * devices verified with the chooser's key of that day. Once her account withdrew that key
   * (deletion), she can choose no more — this last choice my devices saw stays the one that
   * counts here. The higher number wins; two different ones with the same number cancel.
   */
  choices?: Record<string, KnownChoice>;
};

/** A trustee choice as verified here (§29): its number, the trustee's key, the chooser's signing key. */
export type KnownChoice = { seq: number; trustee: string; trusteeIdentity: string; signer: string; conflict?: true };

export function choiceOf(store: TrustStore, key: string): KnownChoice | null {
  const c = store.choices?.[key];
  return c && !c.conflict && typeof c.seq === "number" && typeof c.trustee === "string" && typeof c.trusteeIdentity === "string" && typeof c.signer === "string"
    ? c
    : null;
}

const sameChoice = (a: KnownChoice, b: KnownChoice) =>
  a.seq === b.seq && a.trustee === b.trustee && a.trusteeIdentity === b.trusteeIdentity && a.signer === b.signer;

function mergeChoice(l: KnownChoice | undefined, r: KnownChoice): KnownChoice {
  if (!l || r.seq > l.seq) return r;
  if (r.seq < l.seq || l.conflict || sameChoice(l, r)) return l;
  return { ...l, conflict: true };
}

/** §29: noted when verified; never below a higher number already noted. */
export function withChoice(store: TrustStore, key: string, c: KnownChoice): TrustStore {
  const had = store.choices?.[key];
  const next = mergeChoice(had, c);
  return next === had ? store : { ...store, choices: { ...(store.choices ?? {}), [key]: next } };
}

/** The guest of one interview as a human confirmed her (H4) — exactly this key. */
export type KnownGuest = { userId: string; identityId: string; fingerprint: string; at?: string };

export function guestOf(store: TrustStore, interviewId: string): KnownGuest | null {
  const g = store.guests?.[interviewId];
  return g && typeof g.userId === "string" && typeof g.identityId === "string" && typeof g.fingerprint === "string" ? g : null;
}

/** A human here said: this is the guest of the interview (replaces what was known — her decision). */
export function withGuest(store: TrustStore, interviewId: string, g: KnownGuest, now = new Date()): TrustStore {
  return { ...store, guests: { ...(store.guests ?? {}), [interviewId]: { ...g, at: now.toISOString() } } };
}

/** Two of my devices pinned different origins for one answer — neither is taken. */
export const ORIGIN_CONFLICT = "!";

export function originOf(store: TrustStore, storyId: string): string | undefined {
  return store.origins?.[storyId];
}

export function withAnswerOrigin(store: TrustStore, storyId: string, originSig: string): TrustStore {
  const had = originOf(store, storyId);
  if (had === originSig || had === ORIGIN_CONFLICT) return store;
  return { ...store, origins: { ...(store.origins ?? {}), [storyId]: had === undefined ? originSig : ORIGIN_CONFLICT } };
}

/** P14-2: the family my devices saw this answer's interview belong to (or `CONFLICT`). */
export function answerFamilyOf(store: TrustStore, storyId: string): string | undefined {
  const f = store.answerFamilies?.[storyId];
  return typeof f === "string" ? f : undefined;
}

/** P14-2: noted once; a second, different family makes it `CONFLICT` (then none counts). */
export function withAnswerFamily(store: TrustStore, storyId: string, familyId: string): TrustStore {
  const had = answerFamilyOf(store, storyId);
  if (had === familyId || had === ORIGIN_CONFLICT) return store;
  return { ...store, answerFamilies: { ...(store.answerFamilies ?? {}), [storyId]: had === undefined ? familyId : ORIGIN_CONFLICT } };
}

export function seqOf(store: TrustStore, key: string): number {
  return Number(store.seqs?.[key] ?? 0);
}

export function withSeq(store: TrustStore, key: string, n: number): TrustStore {
  if (seqOf(store, key) >= n) return store;
  return { ...store, seqs: { ...(store.seqs ?? {}), [key]: n } };
}

export function emptyTrustStore(): TrustStore {
  return { version: 1, entries: {} };
}

export type Observation =
  | { status: "new"; store: TrustStore }
  | { status: "known"; store: TrustStore }
  | { status: "changed"; store: TrustStore }
  | { status: "invalid"; store: TrustStore };

export type ObservedKey = {
  userId: string;
  identityId: string;
  pub: PublicAccountKey;
  selfSig: Uint8Array;
};

/**
 * Feed every public key the server hands us through here BEFORE using it.
 * Returns a new store (the input is not mutated).
 */
export async function observe(
  store: TrustStore,
  k: ObservedKey,
  now = new Date(),
  /** Recorded on a NEW entry; an existing entry keeps its own (see withOrigin). */
  origin?: TrustOrigin,
  /** Where a NEW "tofu" entry was taken (P11-7); an existing one: withTofuScope. */
  tofuScope?: string,
): Promise<Observation> {
  if (!verifySelf(k.pub, k.userId, k.selfSig)) return { status: "invalid", store };
  const fp = await fingerprint(k.pub);
  const key: TrustedKey = {
    identityId: k.identityId,
    x25519Pub: toB64url(k.pub.x25519Pub),
    edPk: toB64url(k.pub.edPk),
    fingerprint: fp,
  };
  const existing = store.entries[k.userId];

  if (!existing) {
    const entry: TrustEntry = {
      ...key,
      firstSeen: now.toISOString(),
      ...(origin ? { origin } : {}),
      ...(origin === "tofu" && tofuScope ? { tofuScopes: [tofuScope] } : {}),
      verified: false,
      previous: [],
    };
    return { status: "new", store: withEntry(store, k.userId, entry) };
  }
  if (existing.fingerprint === fp) {
    // Same key; a stale pending change (server flip-flopping) is dropped.
    if (!existing.pendingChange && existing.identityId === k.identityId) return { status: "known", store };
    const { pendingChange: _drop, ...rest } = existing;
    return { status: "known", store: withEntry(store, k.userId, { ...rest, identityId: k.identityId }) };
  }
  if (existing.pendingChange?.fingerprint === fp) return { status: "changed", store };
  const entry: TrustEntry = { ...existing, pendingChange: { ...key, seen: now.toISOString() } };
  return { status: "changed", store: withEntry(store, k.userId, entry) };
}

/** A human confirmed the new key (rescue, design §6.2) — or a vouch did (origin "vouched"). */
export function acceptChange(
  store: TrustStore,
  userId: string,
  expectedFingerprint: string,
  origin: TrustOrigin = "confirmed",
): TrustStore {
  const e = store.entries[userId];
  if (!e?.pendingChange || e.pendingChange.fingerprint !== expectedFingerprint) {
    // The key on screen is not the key we would adopt — refuse rather than guess.
    throw new Error("acceptChange: no matching pending change");
  }
  const { seen: _seen, ...next } = e.pendingChange;
  return withEntry(store, userId, {
    ...next,
    firstSeen: e.firstSeen,
    origin,
    verified: false,
    // The adopted key is never among its own predecessors (KP-05).
    previous: [...new Set([...e.previous, e.fingerprint])].filter((f) => f !== next.fingerprint),
  });
}

/**
 * KP-05 (Klickprobe 26.10.2026): an entry that fell back to a key the person
 * had moved away from carries its own fingerprint among the previous ones.
 * Returns the fingerprint this device had adopted last after it — the key to
 * go back to — or null for a sound entry.
 */
export function rolledBackTo(e: TrustEntry): string | null {
  const at = e.previous.lastIndexOf(e.fingerprint);
  if (at < 0) return null;
  const later = e.previous.slice(at + 1).filter((f) => f !== e.fingerprint);
  return later.length > 0 ? later[later.length - 1] : null;
}

/** Puts back the key `rolledBackTo` named (the caller matched it by fingerprint). */
export function restoreRolledBack(store: TrustStore, userId: string, key: TrustedKey): TrustStore {
  const e = store.entries[userId];
  if (!e || rolledBackTo(e) !== key.fingerprint) throw new Error("restoreRolledBack: not that entry's key");
  const { pendingChange: _drop, ...rest } = e;
  return withEntry(store, userId, {
    ...rest,
    ...key,
    verified: false,
    previous: [...new Set([...e.previous, e.fingerprint])].filter((f) => f !== key.fingerprint),
  });
}

const RANK: Record<TrustOrigin | "legacy", number> = { tofu: 0, vouched: 1, confirmed: 2, legacy: 2 };
const rankOf = (o: TrustOrigin | undefined) => RANK[o ?? "legacy"];

/** The stronger of two origins (a confirmation outranks a vouch, a vouch first use). */
function strongerOrigin(a: TrustOrigin | undefined, b: TrustOrigin | undefined): TrustOrigin | undefined {
  return rankOf(a) >= rankOf(b) ? a : b;
}

/** Raise the origin of the CURRENT key of a person (never lowers it). */
export function withOrigin(store: TrustStore, userId: string, origin: TrustOrigin): TrustStore {
  const e = store.entries[userId];
  if (!e || rankOf(e.origin) >= rankOf(origin)) return store;
  const { tofuScopes: _t, ...rest } = e;
  return withEntry(store, userId, { ...rest, origin });
}

/** The mark of a first use taken from a signed row (rowVerify.ts) — no key scope at all. */
export const ROW_TOFU = "row";

/** The mark of a first use taken from an envelope of this scope. */
export const tofuScopeOf = (scope: string, scopeId: string) => `${scope}:${scopeId}`;

/**
 * Whether this entry's key may open envelopes of the scope marked `tag` (P11-7):
 * anything but a first-use key taken somewhere else. Old "tofu" entries without
 * a mark count everywhere (as before 02.12.2026).
 */
export function trustedIn(e: TrustEntry | undefined, tag: string): e is TrustEntry {
  return !!e && (e.origin !== "tofu" || !e.tofuScopes || e.tofuScopes.includes(tag));
}

/** A first-use key, now also taken in the scope marked `tag` (a newcomer there too). */
export function withTofuScope(store: TrustStore, userId: string, tag: string): TrustStore {
  const e = store.entries[userId];
  if (!e || e.origin !== "tofu" || !e.tofuScopes || e.tofuScopes.includes(tag)) return store;
  return withEntry(store, userId, { ...e, tofuScopes: [...e.tofuScopes, tag] });
}

/**
 * Whether this person's key may earn a silent release or count as a voucher
 * (S-18): anything but a first-use key. Entries from before 17.10.2026 count
 * (P1-1).
 */
export function earnsSilentTrust(store: TrustStore, userId: string): boolean {
  const e = store.entries[userId];
  return !!e && e.origin !== "tofu";
}

/**
 * Safety code compared and matching (design §5.5). That is a human saying yes on
 * this device, so the key counts as confirmed from now on — a first-use or a
 * vouched entry is raised (R3-4, Etappe 5 §16.4: a guest's device trusts nobody
 * silently until she compared a code).
 */
export function markVerified(store: TrustStore, userId: string, expectedFingerprint: string): TrustStore {
  const e = store.entries[userId];
  if (!e || e.fingerprint !== expectedFingerprint) throw new Error("markVerified: fingerprint mismatch");
  return withEntry(store, userId, { ...e, verified: true, origin: "confirmed" });
}

/**
 * Whether this device knows the person's CURRENT key from its own check (§16.4):
 * a human said yes here (card or safety code), or the entry predates the
 * origins (P1-1). Neither a vouch by someone else nor a first use counts, and
 * never while a different key waits for a decision. The one test for keys that
 * may name holders of a private answer.
 */
export function confirmedHere(store: TrustStore, userId: string): boolean {
  const e = store.entries[userId];
  return !!e && !e.pendingChange && (e.origin === "confirmed" || e.origin === undefined);
}

/**
 * The key to verify a sender's signature with. Only the ACCEPTED key — a
 * pending change is never used for verification.
 */
export function trustedKey(store: TrustStore, userId: string): (PublicAccountKey & { identityId: string }) | null {
  const e = store.entries[userId];
  if (!e) return null;
  return { identityId: e.identityId, x25519Pub: fromB64url(e.x25519Pub), edPk: fromB64url(e.edPk) };
}

export function pendingChanges(store: TrustStore): string[] {
  return Object.entries(store.entries)
    .filter(([, e]) => e.pendingChange)
    .map(([userId]) => userId);
}

function withEntry(store: TrustStore, userId: string, entry: TrustEntry): TrustStore {
  return { ...store, entries: { ...store.entries, [userId]: entry } };
}

export function parseTrustStore(json: string): TrustStore {
  const v = JSON.parse(json) as Partial<TrustStore>;
  if (v?.version !== 1 || typeof v.entries !== "object" || v.entries === null) {
    throw new Error("parseTrustStore: unknown format");
  }
  return v as TrustStore;
}

/**
 * Merge the trust store of another of MY devices (synced, design §5.4) into
 * this one. Conservative on conflict: if both devices trust different keys for
 * a person, this device keeps its own and parks the other as a pending change —
 * unless the other device ALREADY confirmed a change away from our key (our
 * fingerprint is in its `previous`), in which case a human said yes there.
 */
export function mergeTrustStores(local: TrustStore, remote: TrustStore): TrustStore {
  const entries: Record<string, TrustEntry> = { ...local.entries };
  for (const [userId, r] of Object.entries(remote.entries)) {
    const l = entries[userId];
    if (!l) {
      entries[userId] = r;
    } else if (l.fingerprint === r.fingerprint) {
      const { pendingChange: _drop, ...base } = l;
      const pending = l.pendingChange ?? r.pendingChange;
      const origin = strongerOrigin(l.origin, r.origin);
      const { origin: _o, tofuScopes: _t, ...rest } = base;
      // Both first uses (else the origin would be stronger): the scopes of both —
      // and one without a mark is valid everywhere, so the merge is too.
      const tofuScopes =
        origin === "tofu" && l.tofuScopes && r.tofuScopes ? [...new Set([...l.tofuScopes, ...r.tofuScopes])] : undefined;
      entries[userId] = {
        ...rest,
        ...(origin ? { origin } : {}),
        ...(tofuScopes ? { tofuScopes } : {}),
        firstSeen: l.firstSeen < r.firstSeen ? l.firstSeen : r.firstSeen,
        verified: l.verified || r.verified,
        previous: [...new Set([...l.previous, ...r.previous])],
        ...(pending ? { pendingChange: pending } : {}),
      };
    } else if (l.previous.includes(r.fingerprint) || r.previous.includes(l.fingerprint)) {
      // One side moved on from the other's key: it wins, and the key left
      // behind is never parked as a change back (KP-05). Both claiming it means
      // one side fell back — the side that did not.
      const lMoved = l.previous.includes(r.fingerprint);
      const rMoved = r.previous.includes(l.fingerprint);
      const w = lMoved && rMoved ? (rolledBackTo(l) && !rolledBackTo(r) ? r : l) : lMoved ? l : r;
      const previous = [...new Set([...l.previous, ...r.previous, l.fingerprint, r.fingerprint])].filter(
        (f) => f !== w.fingerprint,
      );
      const { pendingChange: pc, ...base } = w;
      entries[userId] = { ...base, previous, ...(pc && !previous.includes(pc.fingerprint) ? { pendingChange: pc } : {}) };
    } else {
      const { firstSeen: _f, verified: _v, previous: _p, pendingChange: _pc, ...key } = r;
      entries[userId] = { ...l, pendingChange: { ...key, seen: r.firstSeen } };
    }
  }
  const seqs: Record<string, number> = { ...(local.seqs ?? {}) };
  for (const [k, n] of Object.entries(remote.seqs ?? {})) seqs[k] = Math.max(Number(seqs[k] ?? 0), Number(n) || 0);
  // P10-1: a pinned origin travels to my other devices; two different ones cancel each other.
  const origins: Record<string, string> = { ...(local.origins ?? {}) };
  for (const [k, v] of Object.entries(remote.origins ?? {})) {
    if (typeof v !== "string") continue;
    origins[k] = origins[k] === undefined || origins[k] === v ? v : ORIGIN_CONFLICT;
  }
  // P14-2: the family noted for an answer travels like its origin; two different ones cancel.
  const answerFamilies: Record<string, string> = { ...(local.answerFamilies ?? {}) };
  for (const [k, v] of Object.entries(remote.answerFamilies ?? {})) {
    if (typeof v !== "string") continue;
    answerFamilies[k] = answerFamilies[k] === undefined || answerFamilies[k] === v ? v : ORIGIN_CONFLICT;
  }
  // §29: a noted trustee choice travels too — the higher number wins, a disagreement cancels.
  const choices: Record<string, KnownChoice> = { ...(local.choices ?? {}) };
  for (const [k, c] of Object.entries(remote.choices ?? {})) {
    if (c && typeof c.seq === "number" && typeof c.trustee === "string" && typeof c.trusteeIdentity === "string" && typeof c.signer === "string") {
      choices[k] = mergeChoice(choices[k], c);
    }
  }
  // §28: a guest known on my other device travels too; two different ones — the later
  // human decision wins (a replayed older state never overrides a newer one here).
  const guests: Record<string, KnownGuest> = { ...(local.guests ?? {}) };
  for (const [k, g] of Object.entries(remote.guests ?? {})) {
    const r = guestOf(remote, k);
    if (!r) continue;
    const l = guests[k];
    if (!l || ((r.at ?? "") > (l.at ?? "") && (r.userId !== l.userId || r.identityId !== l.identityId || r.fingerprint !== l.fingerprint))) guests[k] = g;
  }
  return {
    version: 1,
    entries,
    ...(Object.keys(seqs).length > 0 ? { seqs } : {}),
    ...(Object.keys(origins).length > 0 ? { origins } : {}),
    ...(Object.keys(guests).length > 0 ? { guests } : {}),
    ...(Object.keys(answerFamilies).length > 0 ? { answerFamilies } : {}),
    ...(Object.keys(choices).length > 0 ? { choices } : {}),
  };
}
