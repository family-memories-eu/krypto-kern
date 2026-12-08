// =============================================================================
// Content keys of a scope (family / collaborative story) on this device
// (docs/e2e-design.md §4.2, §5.3, §6.2, §7):
//
//   loadScopeKeys      open MY envelopes of a scope, every version, verifying
//                      each sender against the trust store
//   decideRelease      may a waiting person get the key without a human? (pure)
//   releasePending     seal all versions I hold for those who may
//   fillVersion        seal one (new) version for everyone allowed; complete it
//                      once nobody is missing
//   createScopeKeyVersion   first key of a scope, or a rotation
//   ensureScopeKey     make sure a scope HAS a current key (first key of a
//                      pilot family, or finish one an earlier run left open)
//   loadRowKeys        the scope's keys as non-extractable AES keys, for the
//                      encrypted rows of Etappe 2 (rowCrypto.ts)
//   confirmPerson      a human said yes (newcomer, or rescue): adopt their key
//                      in the trust store, release, and vouch for it (0148)
//   adoptVouched       take a key someone THIS device trusts has vouched for —
//                      one human yes is enough for the whole family
//
// The rule (12.10.2026, docs/e2e-pruefung.md Q14): a person whose key this
// device has never trusted gets NOTHING without a human — not even with a
// signed invitation. The service sends the invitation mails and could accept
// one itself; the signature does not bind the person or their key. It only
// feeds the card's "invited by …". Such people are NOT written to the trust
// store (a later run would find them "known" and release silently). Only a
// key this device already trusts (confirmed here, or known from elsewhere) is
// released to without asking.
// =============================================================================

import type { SupabaseClient } from "@supabase/supabase-js";

import { encodeFields, fromB64url, fromPgBytea, importAesKey, toB64url, toPgBytea, type Bytes } from "./bytes";
import { loadTrustStore, mergeIntoTrustStore, type KeyValueStore } from "./deviceStore";
import { envelopeSignedBy, generateContentKey, openEnvelope, sealEnvelope, type Envelope, type KeyScope } from "./envelope";
import { fingerprint, verifySelf, type PublicAccountKey } from "./identity";
import {
  answerIdFor,
  normalizeEmail,
  signAnswerOrigin,
  signAnswerOriginAck,
  signAnswerReleaseAck,
  signAnswerRelease,
  signAnswerTrustee,
  signAnswerTrusteeAccept,
  signKeyCommit,
  signKeyRevoke,
  signScopeVouch,
  signVouch,
  verifyAnswerOrigin,
  verifyAnswerOriginAck,
  verifyAnswerReleaseAck,
  verifyAnswerRelease,
  verifyAnswerTrustee,
  verifyAnswerTrusteeAccept,
  verifyInvitation,
  verifyKeyCommit,
  verifyKeyRevoke,
  verifyScopeVouch,
  verifyVouch,
} from "./statements";
import { mediaSealKeyV2 } from "./mediaSeal";
import { rowKeyV2 } from "./rowCryptoV2";
import { tagIndexKey } from "./tagIndex";
import { mediaBaseKey } from "./objectKey";
import { safetyCode, safetyCodeHalf } from "./trustCodes";
import {
  acceptChange,
  answerFamilyOf,
  confirmedHere,
  earnsSilentTrust,
  guestOf as guestInStore,
  markVerified,
  observe,
  ORIGIN_CONFLICT,
  choiceOf,
  originOf,
  restoreRolledBack,
  rolledBackTo,
  seqOf,
  tofuScopeOf,
  trustedIn,
  trustedKey,
  withAnswerFamily,
  withAnswerOrigin,
  withChoice,
  withGuest,
  withOrigin,
  withSeq,
  withTofuScope,
  type TrustStore,
} from "./trustStore";
import { akOriginOf, syncTrustStore, type VaultReady } from "./vault";

export type RingDeps = { supabase: SupabaseClient; userId: string; kv: KeyValueStore };
export type ContentScope = Exclude<KeyScope, "avatar">;

type IdentityRow = { id: string; user_id: string; x25519_pub: string; ed25519_pub: string; self_sig: string };

export type PendingRow = {
  user_id: string;
  identity_id: string;
  x25519_pub: string;
  ed25519_pub: string;
  self_sig: string;
  had_previous_key: boolean;
  invitation_id: string | null;
  invitation_email: string | null;
  invitation_role: string | null;
  invitation_expires_at: string | null;
  inviter: string | null;
  inviter_sig: string | null;
};

const pubOf = (r: { x25519_pub: string; ed25519_pub: string }): PublicAccountKey => ({
  x25519Pub: fromPgBytea(r.x25519_pub),
  edPk: fromPgBytea(r.ed25519_pub),
});

/** Same string on both sides of the signature, whatever precision PostgREST sends. */
export function normalizeExpiry(v: string | null | undefined): string {
  return v ? new Date(v).toISOString() : "";
}

// --- Decision (pure) ------------------------------------------------------------

const selfOf = (d: RingDeps, ready: VaultReady) => ({
  userId: d.userId,
  pub: { x25519Pub: ready.ak.x25519Pub, edPk: ready.ak.edPk },
});

export type Decision =
  | { kind: "release"; store: TrustStore; pub: PublicAccountKey }
  | {
      kind: "confirm";
      reason: "changed" | "unsigned" | "new";
      fingerprint: string;
      pub: PublicAccountKey;
      /** reason "new": the person whose signed invitation this is (a hint, never a release). */
      invitedBy?: string;
    }
  | { kind: "invalid" };

export async function decideRelease(
  row: PendingRow,
  scope: KeyScope,
  scopeId: string,
  store: TrustStore,
  /** This device's own person — not in its own trust store, but trusted as inviter. */
  self?: { userId: string; pub: PublicAccountKey },
  /**
   * Identities this scope may go to without a human (P1-2, 17.10.2026): in a
   * rotation, those who provably held the previous version (holdersOf); later,
   * those vouched for in THIS scope by a holder (scopeVouchedFor). A known key
   * alone no longer earns a silent release — joining a second family, coming
   * back after leaving, a key taken on first use: a human decides. Absent = no
   * proof = a card.
   */
  heldPrior?: ReadonlySet<string>,
): Promise<Decision> {
  const pub = pubOf(row);
  const seen = await observe(store, {
    userId: row.user_id,
    identityId: row.identity_id,
    pub,
    selfSig: fromPgBytea(row.self_sig),
  });
  if (seen.status === "invalid") return { kind: "invalid" };
  if (seen.status === "known") {
    // A profile picture has no versions per family; it goes to anyone known (E3.6).
    if (scope === "avatar") return { kind: "release", store: seen.store, pub };
    if (earnsSilentTrust(seen.store, row.user_id) && heldPrior?.has(row.identity_id)) {
      return { kind: "release", store: seen.store, pub };
    }
    // Known, but not in this scope before (or only taken on first use): the
    // newcomer card below — never silently (S-05, S-18).
  }
  const fp = await fingerprint(pub);
  if (seen.status === "changed") return { kind: "confirm", reason: "changed", fingerprint: fp, pub };

  // A profile picture has no invitations (E3.6): a newcomer is never released
  // to without a human — and avatars never ask one (releaseOwnAvatar).
  if (scope === "avatar") return { kind: "confirm", reason: "unsigned", fingerprint: fp, pub };

  // status "new": always a human. A valid invitation signed by someone this
  // device trusts only names the inviter on the card.
  const inviter = !row.inviter
    ? null
    : self && row.inviter === self.userId
      ? self.pub
      : trustedKey(store, row.inviter);
  const ok =
    // A private answer (0213) has no invitations: its holders are named by signed statements (keyRing answerNamed).
    scope !== "answer" &&
    !!inviter &&
    !!row.inviter_sig &&
    !!row.invitation_id &&
    !!row.invitation_email &&
    !!row.invitation_role &&
    verifyInvitation(
      inviter,
      {
        scope: scope as Exclude<ContentScope, "answer">,
        scopeId,
        invitationId: row.invitation_id,
        email: normalizeEmail(row.invitation_email),
        role: row.invitation_role,
        expiresAt: normalizeExpiry(row.invitation_expires_at),
      },
      fromPgBytea(row.inviter_sig),
    );
  return ok
    ? { kind: "confirm", reason: "new", fingerprint: fp, pub, invitedBy: row.inviter! }
    : { kind: "confirm", reason: "unsigned", fingerprint: fp, pub };
}

// --- Who held a version (P1-2, 0164) ------------------------------------------------

type Holder = { userId: string; identityId: string; x25519Pub: Uint8Array };
type PriorRow = {
  recipient: string;
  recipient_identity: string;
  sender: string;
  sender_identity: string;
  enc: string;
  ct: string;
  sig: string;
};

/**
 * The identities among `people` that provably held `version` of the scope: an
 * envelope to exactly that key, signed by me or by someone this device trusts
 * as more than a first use (0164 hands releasers the envelopes, without the
 * keys inside). The server can leave a proof out — then a card follows — but
 * cannot forge one. Any error: no proof at all.
 */
async function holdersOf(
  d: RingDeps,
  ready: VaultReady,
  scope: KeyScope,
  scopeId: string,
  version: number | null,
  people: Holder[],
  store: TrustStore,
): Promise<Set<string>> {
  const out = new Set<string>();
  if (version === null || version < 1 || people.length === 0 || scope === "avatar") return out;
  const { data, error } = await d.supabase.rpc("e2e_prior_envelopes", {
    _scope: scope,
    _scope_id: scopeId,
    _version: version,
    _recipients: [...new Set(people.map((p) => p.userId))],
  });
  if (error || !Array.isArray(data)) return out;
  for (const r of data as PriorRow[]) {
    const who = people.find((p) => p.userId === r.recipient && p.identityId === r.recipient_identity);
    if (!who) continue;
    let senderPub: PublicAccountKey | null = null;
    if (r.sender === d.userId && r.sender_identity === ready.identityId) {
      senderPub = { x25519Pub: ready.ak.x25519Pub, edPk: ready.ak.edPk };
    } else if (earnsSilentTrust(store, r.sender) && store.entries[r.sender].identityId === r.sender_identity) {
      senderPub = trustedKey(store, r.sender);
    }
    if (!senderPub) continue;
    try {
      const env: Envelope = {
        scope,
        scopeId,
        version,
        recipient: r.recipient,
        enc: fromPgBytea(r.enc),
        ct: fromPgBytea(r.ct),
        sender: r.sender,
        sig: fromPgBytea(r.sig),
      };
      if (envelopeSignedBy(env, who.x25519Pub, senderPub)) out.add(who.identityId);
    } catch {
      // a malformed row proves nothing
    }
  }
  return out;
}

const holderOf = (row: PendingRow): Holder => ({
  userId: row.user_id,
  identityId: row.identity_id,
  x25519Pub: pubOf(row).x25519Pub,
});

/**
 * The waiting identities a human confirmed FOR THIS SCOPE AND VERSION (0164, fm/vouch/v2):
 * on one of my own devices, or by someone this device trusts (more than a
 * first use) who provably holds `version` of the scope. That vouch is what
 * lets a device release silently AFTER a rotation — e.g. a newcomer one member
 * confirmed while not holding the current version. Somebody who left and is
 * brought back by the server has none: a card.
 */
async function scopeVouchedFor(
  d: RingDeps,
  ready: VaultReady,
  scope: KeyScope,
  scopeId: string,
  version: number | null,
  rows: PendingRow[],
  store: TrustStore,
): Promise<Set<string>> {
  const out = new Set<string>();
  // A private answer (0213) has no scope vouches (key_scope_vouches refuses them).
  if (scope === "avatar" || scope === "answer" || rows.length === 0 || version === null) return out;
  const { data, error } = await d.supabase
    .from("key_scope_vouches")
    .select("voucher, voucher_identity, subject, subject_identity, sig")
    .eq("scope", scope)
    .eq("scope_id", scopeId)
    .eq("version", version)
    .in("subject_identity", [...new Set(rows.map((r) => r.identity_id))]);
  if (error || !Array.isArray(data) || data.length === 0) return out;
  const vouches = data as { voucher: string; voucher_identity: string; subject: string; subject_identity: string; sig: string }[];
  const vouchers: Holder[] = [];
  for (const id of new Set(vouches.map((v) => v.voucher))) {
    if (id === d.userId || !earnsSilentTrust(store, id)) continue;
    const e = store.entries[id];
    vouchers.push({ userId: id, identityId: e.identityId, x25519Pub: fromB64url(e.x25519Pub) });
  }
  const holding = await holdersOf(d, ready, scope, scopeId, version, vouchers, store);
  const me = { x25519Pub: ready.ak.x25519Pub, edPk: ready.ak.edPk };
  for (const v of vouches) {
    const row = rows.find((r) => r.user_id === v.subject && r.identity_id === v.subject_identity);
    if (!row || v.voucher === v.subject) continue;
    const mine = v.voucher === d.userId && v.voucher_identity === ready.identityId;
    if (!mine && !holding.has(v.voucher_identity)) continue;
    const voucherPub = mine ? me : trustedKey(store, v.voucher);
    if (!voucherPub) continue;
    const statement = {
      scope: scope as Exclude<ContentScope, "answer">,
      scopeId,
      version,
      subject: v.subject,
      subjectIdentity: v.subject_identity,
      fingerprint: await fingerprint(pubOf(row)),
    };
    try {
      if (verifyScopeVouch(voucherPub, statement, fromPgBytea(v.sig))) out.add(v.subject_identity);
    } catch {
      // a malformed row proves nothing
    }
  }
  return out;
}

// --- Private answers (0213, Etappe 5, docs/fragen-an-etappe5-entwurf.md §16) ----

type NamedKey = { userId: string; identityId: string; pub: PublicAccountKey };

/**
 * Keys of a private answer's holders: identity id → person and fingerprint.
 * `authority` (R6-2, sixth round): the key may sign something NEW today and get
 * the answer's key — otherwise (an earlier key from the origin) it only opens
 * older versions it sealed back then, read only.
 */
export type AnswerNamed = Map<string, { userId: string; fingerprint: string; authority?: boolean }>;

type AnswerStoryRow = {
  author_id: string | null;
  interview_id: string | null;
  answer_interview_id: string | null;
  private_answer: boolean;
  released_at: string | null;
  released_by: string | null;
  release_sig: string | null;
  release_sig_identity: string | null;
  answer_origin_sig: string | null;
  answer_origin_identity: string | null;
  answer_narrator_id: string | null;
  answer_narrator_identity: string | null;
  answer_chooser_id: string | null;
  answer_trustee_seq: number | null;
  answer_first_key_commit: string | null;
};

/** A person's current account key as the server lists it — only to check a statement ABOUT them. */
export async function currentKeyOf(d: RingDeps, userId: string): Promise<(NamedKey & { fingerprint: string }) | null> {
  const { data, error } = await d.supabase
    .from("user_identity_keys")
    .select("id, user_id, x25519_pub, ed25519_pub, self_sig")
    .eq("user_id", userId)
    .is("replaced_at", null)
    .maybeSingle();
  const row = data as IdentityRow | null;
  if (error || !row || row.user_id !== userId) return null;
  const pub = pubOf(row);
  if (!verifySelf(pub, userId, fromPgBytea(row.self_sig))) return null;
  return { userId, identityId: row.id, pub, fingerprint: await fingerprint(pub) };
}

/**
 * An account key by its id, self-signed by its person — only to check a
 * statement that NAMES it (§16): whether it is the right key is what the
 * statement's signature says, never the server.
 */
async function keyById(d: RingDeps, userId: string, identityId: string): Promise<(NamedKey & { fingerprint: string }) | null> {
  const { data, error } = await d.supabase
    .from("user_identity_keys")
    .select("id, user_id, x25519_pub, ed25519_pub, self_sig")
    .eq("id", identityId)
    .maybeSingle();
  const row = data as IdentityRow | null;
  if (error || !row || row.user_id !== userId || row.id !== identityId) return null;
  const pub = pubOf(row);
  if (!verifySelf(pub, userId, fromPgBytea(row.self_sig))) return null;
  return { userId, identityId, pub, fingerprint: await fingerprint(pub) };
}

/** P8-4: whose key this is — for a tombstone the only trace of the deleted account. */
async function keyOwner(d: RingDeps, identityId: string): Promise<string | null> {
  const { data, error } = await d.supabase.from("user_identity_keys").select("user_id").eq("id", identityId).maybeSingle();
  const row = data as { user_id: string } | null;
  return error || !row ? null : row.user_id;
}

const trusteeSeqKey = (userId: string, interviewId: string, chooser: string) => `answer-trustee-seq:${userId}:${interviewId}:${chooser}`;
/**
 * R7-1 (seventh round): which choice THIS device signed itself — a device-local
 * mark the server cannot turn back. Only the device that signed the choice in
 * force hands the trustee the answer's key on its own word; a sync alone cannot
 * tell a device that the server keeps its devices apart.
 */
/**
 * P9-6 (ninth round): does the key my choice names still reach the trustee — her
 * key of today, or a successor a human confirmed here (R6-3)? After she started
 * over without a compared code, new answers no longer reach her, so the surface
 * must not call her a safeguard.
 */
export async function trusteeKeyServes(d: RingDeps, ready: VaultReady, trustee: string | null, trusteeIdentity: string | null): Promise<boolean> {
  if (!trustee) return true;
  if (!trusteeIdentity) return false;
  const k = await keyById(d, trustee, trusteeIdentity);
  return !!k && !!(await authorityOf(d, ready, await loadTrustStore(d.kv, d.userId), k));
}

const signedChoiceKey = (userId: string, interviewId: string) => `answer-trustee-signed:${userId}:${interviewId}`;
type SignedChoice = { seq: number; trustee: string | null };

/**
 * P8-2 (eighth round): did THIS device sign my choice in force (number and
 * person)? Only then does it hand the trustee the keys of what it records
 * (R7-1). On my other devices the trustee gets nothing new until I sign the
 * same person again there — the surface must not call her a safeguard here.
 */
export async function trusteeChoiceSignedHere(
  d: Pick<RingDeps, "kv" | "userId">,
  interviewId: string,
  seq: number,
  trustee: string | null,
): Promise<boolean> {
  if (!trustee) return true;
  const mine = await d.kv.get<SignedChoice>(signedChoiceKey(d.userId, interviewId));
  return !!mine && mine.seq === seq && mine.trustee === trustee;
}

/** R6-1: the same number in my synced trust store — known to all my devices. */
const seqName = (interviewId: string, chooser: string) => `${interviewId}:${chooser}`;
async function seenSeq(d: RingDeps, store: TrustStore, interviewId: string, chooser: string): Promise<number> {
  return Math.max(Number((await d.kv.get(trusteeSeqKey(d.userId, interviewId, chooser))) ?? 0), seqOf(store, seqName(interviewId, chooser)));
}
async function noteSeq(d: RingDeps, interviewId: string, chooser: string, n: number): Promise<void> {
  await d.kv.set(trusteeSeqKey(d.userId, interviewId, chooser), Math.max(n, Number((await d.kv.get(trusteeSeqKey(d.userId, interviewId, chooser))) ?? 0)));
  await mergeIntoTrustStore(d.kv, d.userId, withSeq(await loadTrustStore(d.kv, d.userId), seqName(interviewId, chooser), n));
}
const releasedKey = (userId: string, storyId: string) => `answer-released:${userId}:${storyId}`;

/**
 * §16.4: me, or a person whose CURRENT key a human confirmed on this device
 * (card or safety code) — never a vouch by someone else, never a first use. The
 * root of every private-answer decision on this device.
 */
function confirmedKey(d: RingDeps, ready: VaultReady, store: TrustStore, userId: string, identityId: string | null): NamedKey | null {
  if (!identityId) return null;
  if (userId === d.userId) {
    return identityId === ready.identityId ? { userId, identityId, pub: { x25519Pub: ready.ak.x25519Pub, edPk: ready.ak.edPk } } : null;
  }
  const e = store.entries[userId];
  if (!e || !confirmedHere(store, userId) || e.identityId !== identityId) return null;
  const pub = trustedKey(store, userId);
  return pub ? { userId, identityId, pub } : null;
}

/**
 * M3 (review round 4): the recorder's key the origin was signed with — also an
 * EARLIER one of a person confirmed here (fingerprint in `previous`, like reading
 * an old version): after „Neu anfangen“ her answers keep their origin.
 */
async function confirmedOrEarlier(
  d: RingDeps,
  ready: VaultReady,
  store: TrustStore,
  userId: string,
  identityId: string | null,
  /** M-2 (fifth round): an earlier key only for an origin this device already proved — never a new one a thief signs with it. */
  provenHere: boolean,
): Promise<NamedKey | null> {
  const now = confirmedKey(d, ready, store, userId, identityId);
  if (now || !identityId || !provenHere) return now;
  // My own earlier key (after „Neu anfangen“ on this device), or a confirmed person's.
  if (userId !== d.userId) {
    const e = store.entries[userId];
    if (!e || !confirmedHere(store, userId)) return null;
    const k = await keyById(d, userId, identityId);
    return k && e.previous.includes(k.fingerprint) ? k : null;
  }
  return keyById(d, userId, identityId);
}

/** A key this device trusts silently (vouched or confirmed) — only to READ a released answer (H-B). */
function silentKey(store: TrustStore, userId: string, identityId: string | null): NamedKey | null {
  const e = store.entries[userId];
  if (!identityId || !e || !earnsSilentTrust(store, userId) || e.identityId !== identityId || e.pendingChange) return null;
  const pub = trustedKey(store, userId);
  return pub ? { userId, identityId, pub } : null;
}

/**
 * M-3 (fifth round): the NEW key of a named holder — her current key, confirmed
 * here, with the named key among her earlier ones. A human said yes to the change
 * on this device, so the holder stays a holder after „Neu anfangen“.
 */
function successorOf(store: TrustStore, userId: string, namedFingerprint: string, identityId: string): NamedKey | null {
  const e = store.entries[userId];
  // R6-3 (sixth round): only after a compared safety code — a card alone („key changed“) is no successor.
  if (!e || !e.verified || !confirmedHere(store, userId) || e.identityId !== identityId || !e.previous.includes(namedFingerprint)) return null;
  const pub = trustedKey(store, userId);
  return pub ? { userId, identityId, pub } : null;
}

/**
 * R6-2/R6-4 (sixth round): the ONE key of a person that may sign something NEW
 * about a private answer today — a release, a trustee choice, the chooser's
 * envelope as proof — and get its key. Mine: my current key. Someone else's:
 * her successor if this device confirmed one by code (then the earlier key, a
 * thief's old device, signs nothing new); none if this device or the server
 * knows the named key was replaced and no successor is confirmed here; else the
 * named key itself.
 */
async function authorityOf(d: RingDeps, ready: VaultReady, store: TrustStore, k: NamedKey & { fingerprint: string }): Promise<(NamedKey & { fingerprint: string }) | null> {
  if (k.userId === d.userId) {
    const pub = { x25519Pub: ready.ak.x25519Pub, edPk: ready.ak.edPk };
    return { userId: d.userId, identityId: ready.identityId, pub, fingerprint: await fingerprint(pub) };
  }
  const e = store.entries[k.userId];
  if (e && e.identityId !== k.identityId) {
    const next = successorOf(store, k.userId, k.fingerprint, e.identityId);
    if (next) return { ...next, fingerprint: await fingerprint(next.pub) };
    if (e.previous.includes(k.fingerprint)) return null;
  }
  const { data } = await d.supabase.from("user_identity_keys").select("replaced_at").eq("id", k.identityId).maybeSingle();
  if ((data as { replaced_at?: string | null } | null)?.replaced_at) return null;
  // P9-5 (§28): a key its own account withdrew on deletion signs nothing new — its tombstone only checks.
  if (await keyRevoked(d, k)) return null;
  return k;
}

/**
 * P9-5 (§28): did this key withdraw itself (fm/key-revoke/v1, signed by exactly this key)?
 * Once seen, kept on this device — a server that later hides the row changes nothing here.
 * (One that hides it from a device that never saw it: the class of R7-3, still open.)
 */
async function keyRevoked(d: RingDeps, k: NamedKey): Promise<boolean> {
  const mark = `revoked:${d.userId}:${k.identityId}`;
  if ((await d.kv.get<boolean>(mark)) === true) return true;
  const { data, error } = await d.supabase.from("identity_key_revocations").select("sig").eq("identity_id", k.identityId).maybeSingle();
  const sig = (data as { sig?: string } | null)?.sig;
  if (error || !sig) return false;
  let ok = false;
  try {
    ok = verifyKeyRevoke(k.pub, { userId: k.userId, identityId: k.identityId }, fromPgBytea(sig));
  } catch {
    ok = false;
  }
  if (ok) await d.kv.set(mark, true);
  return ok;
}

/**
 * P9-5 (§28): my current account key withdraws itself — signed on this device right before
 * the account is deleted; the deletion route stores it in the same breath (only then, so a
 * failed deletion leaves no withdrawn key behind). Best effort: without it the tombstone stays
 * as before.
 */
export function signOwnKeyRevocation(d: Pick<RingDeps, "userId">, ready: VaultReady): { identityId: string; sig: string } {
  const sig = signKeyRevoke(ready.ak, { userId: d.userId, identityId: ready.identityId });
  return { identityId: ready.identityId, sig: toPgBytea(sig) };
}

/**
 * H-A (fifth round): did the CHOOSER's own device give this trustee the answer's
 * key? An envelope of any version to exactly her key, signed by the chooser with
 * the key the origin names. Only that proves the choice was current there — a
 * server can show any other device an old choice, but not forge this envelope.
 */
async function sealedByChooser(d: RingDeps, storyId: string, chooserKeys: NamedKey[], trustee: NamedKey): Promise<boolean> {
  const { data: vs } = await d.supabase.from("key_versions").select("version").eq("scope", "answer").eq("scope_id", storyId);
  for (const { version } of (vs ?? []) as { version: number }[]) {
    const { data, error } = await d.supabase.rpc("e2e_prior_envelopes", { _scope: "answer", _scope_id: storyId, _version: version, _recipients: [trustee.userId] });
    if (error || !Array.isArray(data)) continue;
    for (const r of data as PriorRow[]) {
      const chooser = chooserKeys.find((c) => c.userId === r.sender && c.identityId === r.sender_identity);
      if (r.recipient !== trustee.userId || r.recipient_identity !== trustee.identityId || !chooser) continue;
      try {
        const env: Envelope = { scope: "answer", scopeId: storyId, version, recipient: r.recipient, enc: fromPgBytea(r.enc), ct: fromPgBytea(r.ct), sender: r.sender, sig: fromPgBytea(r.sig) };
        if (envelopeSignedBy(env, trustee.pub.x25519Pub, chooser.pub)) return true;
      } catch {
        // a malformed row proves nothing
      }
    }
  }
  return false;
}

/**
 * H4 (review round 4): whom a member's device knows as the GUEST of this
 * interview — from the card a human confirmed on a signed guest invitation
 * (Etappe 4), or from a safety code compared with her as guest. Never what the
 * server lists as guest: it could name a member (even the owner) instead.
 */
// §28 (point 4): kept in my signed trust store (TrustStore.guests), so my other devices — and
// this one after its storage was cleared — know her too; never in the device store alone.
type KnownGuest = { userId: string; identityId: string; fingerprint: string };
export async function rememberInterviewGuest(d: RingDeps, interviewId: string, g: KnownGuest): Promise<void> {
  const known = { userId: g.userId, identityId: g.identityId, fingerprint: g.fingerprint };
  await mergeIntoTrustStore(d.kv, d.userId, withGuest(await loadTrustStore(d.kv, d.userId), interviewId, known));
}

/** The guest this device (or another of mine, synced) knows as the interview's (H4). */
async function knownGuestOf(d: RingDeps, interviewId: string, storeIn?: TrustStore): Promise<KnownGuest | null> {
  return guestInStore(storeIn ?? (await loadTrustStore(d.kv, d.userId)), interviewId);
}

/** Does this device hold the key of the interview's family? Then it is a member's, not the guest's. */
async function holdsFamilyKeyOf(d: RingDeps, ready: VaultReady, interviewId: string): Promise<boolean> {
  const { data } = await d.supabase.from("interviews").select("family_id").eq("id", interviewId).maybeSingle();
  const familyId = (data as { family_id?: string } | null)?.family_id;
  if (!familyId) return false;
  // N-2: held once, a member's device stays one — even if the server withholds the family's envelopes.
  if ((await d.kv.get<boolean>(`held:${d.userId}:family:${familyId}`)) === true) return true;
  const k = await loadScopeKeys(d, ready, "family", familyId).catch(() => null);
  return !!k && k.keys.size > 0;
}

/**
 * The narrator a recording on THIS device may name (§16.2, H4): on the guest's
 * own device (no family key here) always herself; on a member's device only the
 * guest it knows as such, with exactly her current key — else none may be named.
 */
async function narratorToName(
  d: RingDeps,
  ready: VaultReady,
  interviewId: string,
): Promise<{ kind: "none" } | { kind: "ok"; key: NamedKey & { fingerprint: string } } | { kind: "unconfirmed"; guest: string }> {
  const ownPub = { x25519Pub: ready.ak.x25519Pub, edPk: ready.ak.edPk };
  if (!(await holdsFamilyKeyOf(d, ready, interviewId))) {
    return { kind: "ok", key: { userId: d.userId, identityId: ready.identityId, pub: ownPub, fingerprint: await fingerprint(ownPub) } };
  }
  const { data: g, error } = await d.supabase
    .from("interview_guests")
    .select("user_id")
    .eq("interview_id", interviewId)
    .eq("status", "active")
    .not("user_id", "is", null)
    .limit(1);
  if (error) throw error;
  const guest = ((g ?? []) as { user_id: string | null }[])[0]?.user_id ?? null;
  if (!guest) return { kind: "none" };
  // A member named as guest (or I myself): nobody to name.
  if (guest === d.userId) return { kind: "unconfirmed", guest };
  const k = await currentKeyOf(d, guest);
  const store = await loadTrustStore(d.kv, d.userId);
  const known = await knownGuestOf(d, interviewId, store);
  const ok =
    !!k &&
    !!known &&
    known.userId === k.userId &&
    known.identityId === k.identityId &&
    known.fingerprint === k.fingerprint &&
    !!confirmedKey(d, ready, store, k.userId, k.identityId);
  return ok && k ? { kind: "ok", key: k } : { kind: "unconfirmed", guest };
}

export type AnswerFacts = {
  /** The answer's interview, as its signed origin says (fixed from birth, 0213 answer_interview_id). */
  interviewId: string;
  /** Its holders as this device can prove them (§16.2/§16.3). */
  named: AnswerNamed;
  /** Who chooses its trustee (G1): the narrator of its origin, without one its recorder. */
  chooser: string;
  /** Its recorder as the origin proves her — the expected author once a deletion emptied `author_id` (P8-4). */
  recorder: string;
  /** P10-1: the first key's commitment, signed in the origin (base64url). */
  firstKeyCommit: string;
  /** The origin's signature (pg bytea) — pinned once the first key matches (M-2). */
  originSig: string;
  /** The trustee's identity among `named`, if any — she gets the key only from the chooser's devices (M1). */
  trusteeIdentity: string | null;
  /** R7-2: the trustee as a PERSON — every key of hers, also a confirmed successor, is the trustee. */
  trusteeUserId: string | null;
  /** R7-1: this device itself signed the choice in force — only then does it hand her the key on its own word. */
  trusteeSignedHere: boolean;
  /** A release signed by someone allowed (F4, N-12) — only then is it the family's (§14, H4). */
  releaseVerified: boolean;
  /** P11-9: who may release it by her role (F4/M2, G3) — empty while it is not released. */
  releasers: string[];
  /**
   * H-B (fifth round): proven only from a key this device trusts silently (a
   * vouch): enough to READ a released answer, never to name holders, hand its
   * key on or write — `named` is empty then.
   */
  readOnly: boolean;
};

/**
 * What THIS device can prove about a private answer — never what the server
 * claims (§16, Alex 01.12.2026):
 *  1. origin (fm/answer-origin/v2): signed by its recorder, whose key this device
 *     knows from its own check. It names the narrator (or nobody) — the holders
 *     are fixed there; a guest invited later is in no earlier origin (R3-1);
 *  2. trustee: the choice of the chooser the origin implies (G1), signed with
 *     exactly the chooser's key from the origin, with a number no lower than seen
 *     here, and accepted by the trustee for this chooser (fm/answer-trustee-accept/v2);
 *  3. released: signed by the narrator; once she has no access, by the trustee or
 *     the recorder (N-12/G3 — that access is the server's word).
 * null: not a private answer, or its origin does not hold here.
 */
export async function answerFacts(
  d: RingDeps,
  ready: VaultReady,
  storyId: string,
  storeIn?: TrustStore,
  /** H-B: may a silently trusted recorder do, to READ a released answer? */
  opts: { forReading?: boolean } = {},
): Promise<AnswerFacts | null> {
  const store = storeIn ?? (await loadTrustStore(d.kv, d.userId));
  const { data: st, error } = await d.supabase
    .from("stories")
    .select(
      "author_id, interview_id, answer_interview_id, private_answer, released_at, released_by, release_sig, release_sig_identity, answer_origin_sig, answer_origin_identity, answer_narrator_id, answer_narrator_identity, answer_chooser_id, answer_trustee_seq, answer_first_key_commit",
    )
    .eq("id", storyId)
    .maybeSingle();
  const s = st as AnswerStoryRow | null;
  const iv = s?.answer_interview_id ?? s?.interview_id ?? null;
  if (error || !s?.private_answer || !iv || !s.answer_origin_sig || !s.answer_origin_identity || !s.answer_first_key_commit) return null;
  // P8-4 (Alex 01.12.2026): a deleted account leaves `author_id` empty (0026) while its
  // key stays as a tombstone (0213) — the recorder is then the owner of the origin's key.
  // Safe: that key's self-signature binds the person (keyById), and the origin must
  // verify with exactly that key below.
  const recorderId = s.author_id ?? (await keyOwner(d, s.answer_origin_identity));
  if (!recorderId) return null;

  // 1. the origin — its recorder known here from my own check (M3: also her earlier key, M-2: only
  //    for the origin proven here before), or nothing counts. H-B: to read a released answer, a
  //    recorder trusted silently will do — read only.
  const pinKey = `answer-origin:${d.userId}:${storyId}`;
  // P10-1: pinned here, or by another of my devices (synced trust store) — a conflict counts for nothing.
  const pinned = (await d.kv.get<string>(pinKey)) ?? originOf(store, storyId);
  if (pinned === ORIGIN_CONFLICT) return null;
  // M-2: once proven here, the origin is fixed on this device — another one counts for nothing.
  if (pinned && pinned !== s.answer_origin_sig) return null;
  let recorder = await confirmedOrEarlier(d, ready, store, recorderId, s.answer_origin_identity, !!pinned);
  let readOnly = false;
  const originAcked = async (k: NamedKey) => {
    const { data: acks } = await d.supabase
      .from("answer_origin_acks")
      .select("sig")
      .eq("story_id", storyId)
      .eq("signer", k.userId)
      .eq("signer_identity", k.identityId);
    return ((acks ?? []) as { sig: string }[]).some((a) =>
      verifyAnswerOriginAck(k.pub, { storyId, interviewId: iv, originSig: fromPgBytea(s.answer_origin_sig!) }, fromPgBytea(a.sig)),
    );
  };
  // §28 (4a): the narrator's key that countersigned — her key of today here, also when the
  // origin names an earlier one of hers (then it is her successor, see the authority loop).
  let narratorAck: (NamedKey & { fingerprint: string }) | null = null;
  // R6-5: or through the narrator's countersignature — by exactly the guest this
  // device knows as this interview's guest, with her current key confirmed here.
  if (!recorder && s.answer_narrator_id) {
    const known = await knownGuestOf(d, iv, store);
    const g = known && known.userId === s.answer_narrator_id ? confirmedKey(d, ready, store, known.userId, known.identityId) : null;
    if (g && (await originAcked(g))) {
      recorder = await keyById(d, recorderId, s.answer_origin_identity);
      narratorAck = { ...g, fingerprint: await fingerprint(g.pub) };
    }
  }
  // §28 (4b): or through the countersignature of the chooser's TRUSTEE — whose current key a
  // human compared by code here (verified, not a card, not a vouch). The choice that names her
  // must be signed with exactly the chooser's key the origin names (or the chooser's key of
  // today), and she said yes to it (accept_sig) — checked below, once the origin gives that key;
  // anything missing and this answer counts for nothing here. A member who only CLAIMS a role
  // gets nowhere: she has no such choice (the server cannot sign one).
  // P14-1/P14-4: it proves the ORIGIN only (that its key is the recorder's), never her ROLE —
  // a server can show this fresh device an OLD choice (a trustee since deselected) and nothing
  // here knows a later number. She becomes trustee here only through step 2, i.e. a choice
  // signed with the chooser's key of TODAY (P8-2: „Vertrauensperson auf diesem Gerät neu
  // festlegen“) — the same whether or not the origin is pinned here already.
  type TrusteeRow = {
    trustee_id: string | null;
    trustee_identity: string | null;
    seq: number;
    sig: string | null;
    sig_identity: string | null;
    accept_sig: string | null;
  };
  let trusteeAck: { key: NamedKey & { fingerprint: string }; row: TrusteeRow } | null = null;
  if (!recorder) {
    const chooserId = s.answer_narrator_id ?? recorderId;
    const { data: tr } = await d.supabase
      .from("interview_trustees")
      .select("trustee_id, trustee_identity, seq, sig, sig_identity, accept_sig")
      .eq("interview_id", iv)
      .eq("chooser_id", chooserId)
      .maybeSingle();
    const r = tr as TrusteeRow | null;
    const e = r?.trustee_id ? store.entries[r.trustee_id] : undefined;
    const vp = r?.trustee_id && r.trustee_id !== chooserId && e?.verified ? confirmedKey(d, ready, store, r.trustee_id, e.identityId) : null;
    if (r && vp && r.sig && r.accept_sig && (await originAcked(vp))) {
      recorder = await keyById(d, recorderId, s.answer_origin_identity);
      trusteeAck = { key: { ...vp, fingerprint: await fingerprint(vp.pub) }, row: r };
    }
  }
  if (!recorder && opts.forReading) {
    recorder = silentKey(store, recorderId, s.answer_origin_identity);
    readOnly = !!recorder;
  }
  if (!recorder) return null;
  const recorderFp = await fingerprint(recorder.pub);
  let narrator: (NamedKey & { fingerprint: string }) | null = null;
  if (s.answer_narrator_id) {
    narrator =
      s.answer_narrator_id === recorder.userId && s.answer_narrator_identity === recorder.identityId
        ? { ...recorder, fingerprint: recorderFp }
        : s.answer_narrator_identity
          ? await keyById(d, s.answer_narrator_id, s.answer_narrator_identity)
          : null;
    if (!narrator) return null;
  }
  const origin = {
    storyId,
    interviewId: iv,
    recorder: recorder.userId,
    recorderIdentity: recorder.identityId,
    narrator: narrator?.userId ?? "",
    narratorIdentity: narrator?.identityId ?? "",
    narratorFingerprint: narrator?.fingerprint ?? "",
    trusteeSeq: s.answer_trustee_seq ?? 0,
    firstKeyCommit: fromPgBytea(s.answer_first_key_commit),
  };
  if (!verifyAnswerOrigin(recorder.pub, origin, fromPgBytea(s.answer_origin_sig))) return null;
  // P11-2 to P11-4 (eleventh round): one id, one origin — an origin this id does not hash
  // to is another answer's (or none), however well it is signed. So nothing forged is ever
  // pinned, and two of my devices can never pin different origins for one answer.
  const { storyId: _id, ...body } = origin;
  if ((await answerIdFor(body)) !== storyId) return null;
  // P10-1: the origin is pinned here (M-2) only by loadScopeKeys, once the first key this
  // device OPENS matches the commitment in it — a forged origin is never pinned.
  // R6-5: as its narrator, with my current key, countersign the origin once — for the recorder's next fresh device.
  // §28 (4a): also when the origin names an EARLIER key of mine — my key of today is the one with
  // authority (authorityOf), and this device proved the origin above.
  if (!readOnly && narrator && narrator.userId === d.userId) await ackOrigin(d, ready, storyId, iv, s.answer_origin_sig);
  const named: AnswerNamed = new Map([[recorder.identityId, { userId: recorder.userId, fingerprint: recorderFp }]]);
  if (narrator) named.set(narrator.identityId, { userId: narrator.userId, fingerprint: narrator.fingerprint });

  // 2. the trustee — of the chooser the ORIGIN implies, never the one the server names.
  const chooser: NamedKey = narrator ?? recorder;
  let trustee: (NamedKey & { fingerprint: string }) | null = null;
  let trusteeSignedHere = false;
  // P14-1: named by a choice from the chooser's EARLIER key — may countersign the origin, nothing more.
  let ackOnly = false;
  if (!s.answer_chooser_id || s.answer_chooser_id === chooser.userId) {
    const { data: tr } = await d.supabase
      .from("interview_trustees")
      .select("trustee_id, trustee_identity, seq, sig, sig_identity, accept_sig")
      .eq("interview_id", iv)
      .eq("chooser_id", chooser.userId)
      .maybeSingle();
    const r = tr as {
      trustee_id: string | null;
      trustee_identity: string | null;
      seq: number;
      sig: string | null;
      sig_identity: string | null;
      accept_sig: string | null;
    } | null;
    // M1/R6-1: never below what my devices saw (synced) — nor below the number the origin fixed.
    const seen = Math.max(await seenSeq(d, store, iv, chooser.userId), origin.trusteeSeq);
    // R6-2/R6-4: the choice is signed by the chooser's key of TODAY (also her confirmed successor).
    const chooserNow = await authorityOf(d, ready, store, { ...chooser, fingerprint: await fingerprint(chooser.pub) });
    const signer = r?.sig && chooserNow && r.sig_identity === chooserNow.identityId ? chooserNow : null;
    if (signer && r?.sig && r.seq >= seen) {
      const k = r.trustee_id && r.trustee_identity ? await keyById(d, r.trustee_id, r.trustee_identity) : null;
      const chosen = verifyAnswerTrustee(
        signer.pub,
        { interviewId: iv, seq: r.seq, trustee: r.trustee_id ?? "", trusteeIdentity: r.trustee_id ? (r.trustee_identity ?? "") : "", fingerprint: k?.fingerprint ?? "" },
        fromPgBytea(r.sig),
      );
      // N-3: every valid signed choice — also „nobody“, also before the yes — raises the number seen here.
      if (chosen) await noteSeq(d, iv, chooser.userId, r.seq);
      const accepted =
        !!k &&
        !!r.accept_sig &&
        verifyAnswerTrusteeAccept(
          k.pub,
          { interviewId: iv, chooser: chooser.userId, seq: r.seq, trustee: k.userId, trusteeIdentity: k.identityId },
          fromPgBytea(r.accept_sig),
        );
      // N-9: nobody names herself. H-A: and only the chooser's own device names her
      // on the choice alone; every other device needs the chooser's envelope to her.
      if (chosen && accepted && k && k.userId !== chooser.userId) {
        // The envelope may be from her key of today or the one in the origin (after „Neu anfangen“
        // the trustee keeps the envelope she had) — the CHOICE itself is always signed with today's key.
        // R7-1: „the chooser's device“ means the one that signed THIS choice — another of her
        // devices (that the server may keep apart from the first) needs the proof like anyone else.
        const mine = d.userId === chooser.userId ? await d.kv.get<SignedChoice>(signedChoiceKey(d.userId, iv)) : null;
        trusteeSignedHere = !!mine && mine.seq === r.seq && mine.trustee === k.userId;
        if (trusteeSignedHere || (await sealedByChooser(d, storyId, [chooserNow ?? chooser, chooser], k))) trustee = k;
        // §29 (P9-5 follow-up): noted for all my devices — should her account withdraw this key, it stays the choice.
        if (trustee && !readOnly) {
          const c = { seq: r.seq, trustee: k.userId, trusteeIdentity: k.identityId, signer: signer.identityId };
          await mergeIntoTrustStore(d.kv, d.userId, withChoice(await loadTrustStore(d.kv, d.userId), seqName(iv, chooser.userId), c));
        }
      }
    } else if (
      // §29 (P9-5 follow-up, Alex 05.12.2026): the chooser deleted her account and withdrew her key —
      // she chooses no more, so the last choice my devices verified with that key (synced, noted
      // above) still counts: exactly that number, trustee and signing key, and only after a
      // withdrawal (after „Neu anfangen“ she can choose anew; her earlier key may be a thief's).
      !readOnly &&
      r?.sig &&
      r.accept_sig &&
      r.trustee_id &&
      r.trustee_identity &&
      r.sig_identity &&
      r.seq >= seen &&
      (() => {
        const c = choiceOf(store, seqName(iv, chooser.userId));
        return !!c && c.seq === r.seq && c.trustee === r.trustee_id && c.trusteeIdentity === r.trustee_identity && c.signer === r.sig_identity;
      })()
    ) {
      const signerKey = await keyById(d, chooser.userId, r.sig_identity);
      const k = await keyById(d, r.trustee_id, r.trustee_identity);
      if (
        signerKey &&
        k &&
        k.userId !== chooser.userId &&
        (await keyRevoked(d, signerKey)) &&
        verifyAnswerTrustee(
          signerKey.pub,
          { interviewId: iv, seq: r.seq, trustee: k.userId, trusteeIdentity: k.identityId, fingerprint: k.fingerprint },
          fromPgBytea(r.sig),
        ) &&
        verifyAnswerTrusteeAccept(
          k.pub,
          { interviewId: iv, chooser: chooser.userId, seq: r.seq, trustee: k.userId, trusteeIdentity: k.identityId },
          fromPgBytea(r.accept_sig),
        )
      ) {
        trustee = k;
      }
    } else if (
      // §28 (4b), narrowed by P14-1: on the TRUSTEE's own device a choice naming her, signed with
      // the chooser's key from the origin (made before the chooser started over), lets her
      // COUNTERSIGN the origin for the chooser's fresh device — nothing else: no role here, so
      // no handing on, no release, no raised number. Never with a key its account withdrew (P9-5).
      r?.sig &&
      r.accept_sig &&
      r.trustee_id === d.userId &&
      r.trustee_identity &&
      chooser.userId !== d.userId &&
      r.sig_identity === chooser.identityId &&
      r.seq >= seen &&
      !(await keyRevoked(d, chooser))
    ) {
      const k = await keyById(d, r.trustee_id, r.trustee_identity);
      ackOnly =
        !!k &&
        verifyAnswerTrustee(
          chooser.pub,
          { interviewId: iv, seq: r.seq, trustee: k.userId, trusteeIdentity: k.identityId, fingerprint: k.fingerprint },
          fromPgBytea(r.sig),
        ) &&
        verifyAnswerTrusteeAccept(
          k.pub,
          { interviewId: iv, chooser: chooser.userId, seq: r.seq, trustee: k.userId, trusteeIdentity: k.identityId },
          fromPgBytea(r.accept_sig),
        ) &&
        (await sealedByChooser(d, storyId, [chooser], k));
    }
  }
  // §28 (4b): the origin was proven here through the trustee's countersignature — then the choice
  // naming her must hold against the origin itself, or nothing counts (see above). P14-1: that
  // proves the origin, not her role — she is no trustee, no releaser, no recipient from it.
  if (trusteeAck) {
    const r = trusteeAck.row;
    const seen = Math.max(await seenSeq(d, store, iv, chooser.userId), origin.trusteeSeq);
    const chooserNow = await authorityOf(d, ready, store, { ...chooser, fingerprint: await fingerprint(chooser.pub) });
    const signer = r.sig_identity === chooser.identityId ? chooser : chooserNow && r.sig_identity === chooserNow.identityId ? chooserNow : null;
    const k = r.trustee_id && r.trustee_identity ? await keyById(d, r.trustee_id, r.trustee_identity) : null;
    const vp = trusteeAck.key;
    const holds =
      !!signer &&
      // P14-1: the chooser's key from the origin only while its account has not withdrawn it (P9-5).
      (signer !== chooser || !(await keyRevoked(d, chooser))) &&
      !!k &&
      !!r.sig &&
      !!r.accept_sig &&
      r.seq >= seen &&
      k.userId === vp.userId &&
      k.userId !== chooser.userId &&
      (k.identityId === vp.identityId || !!store.entries[vp.userId]?.previous.includes(k.fingerprint)) &&
      verifyAnswerTrustee(
        signer.pub,
        { interviewId: iv, seq: r.seq, trustee: k.userId, trusteeIdentity: k.identityId, fingerprint: k.fingerprint },
        fromPgBytea(r.sig),
      ) &&
      verifyAnswerTrusteeAccept(
        k.pub,
        { interviewId: iv, chooser: chooser.userId, seq: r.seq, trustee: k.userId, trusteeIdentity: k.identityId },
        fromPgBytea(r.accept_sig),
      );
    if (!holds) return null;
  }
  if (trustee) named.set(trustee.identityId, { userId: trustee.userId, fingerprint: trustee.fingerprint });
  // §28 (4b): as the trustee named here, with my current key, countersign the origin once — for the
  // chooser's (or recorder's) next fresh device, as the narrator does (R6-5).
  if (!readOnly && ((trustee && trustee.userId === d.userId) || ackOnly)) await ackOrigin(d, ready, storyId, iv, s.answer_origin_sig);
  // M-3/R6-2: each holder's key of TODAY has authority (her confirmed successor after
  // „Neu anfangen“); a key from the origin that is no longer hers only opens what it sealed.
  const now = new Map<string, NamedKey & { fingerprint: string }>();
  for (const [identityId, n] of [...named]) {
    const k = await keyById(d, n.userId, identityId);
    let auth = k ? await authorityOf(d, ready, store, k) : null;
    // §28 (4a): the narrator's key that countersigned this origin here is her key of today — a
    // successor this device confirmed (guest of this interview), bound by her own signature.
    if (!auth && narratorAck && n.userId === narratorAck.userId && narrator?.identityId === identityId) auth = narratorAck;
    if (!auth) continue;
    now.set(n.userId, auth);
    const cur = named.get(auth.identityId);
    named.set(auth.identityId, { userId: auth.userId, fingerprint: auth.fingerprint, ...(cur ?? {}), authority: true });
  }
  const authorityFor = (k: NamedKey | null) => (k ? (now.get(k.userId) ?? null) : null);

  // 3. released? (A read-only proof is kept apart: it must never let this device hand the key on.)
  const readKeptKey = `${releasedKey(d.userId, storyId)}:read`;
  const keptKey = readOnly ? readKeptKey : releasedKey(d.userId, storyId);
  let releaseVerified = (await d.kv.get(keptKey)) === true;
  // F4/N-12: while she has access, only the narrator; then her trustee (G3). M2 (Alex
  // 01.12.2026): with a narrator in the origin the recorder never releases; without one, she or the trustee.
  let releasers: (NamedKey | null)[] = [];
  if (s.released_at) {
    let narratorActive = false;
    if (narrator) {
      const { data: g } = await d.supabase
        .from("interview_guests")
        .select("id")
        .eq("interview_id", iv)
        .eq("user_id", narrator.userId)
        .eq("status", "active")
        .limit(1);
      narratorActive = ((g ?? []) as unknown[]).length > 0;
    }
    releasers = narrator ? (narratorActive ? [narrator] : [narrator, trustee]) : [trustee, recorder];
  }
  if (!releaseVerified && s.released_at && s.release_sig && s.released_by && s.release_sig_identity) {
    // R6-2: signed with her key of TODAY (also her confirmed successor) — never an earlier one.
    const allowed = releasers.map(authorityFor);
    const releaser = allowed.find((k) => k && k.userId === s.released_by && k.identityId === s.release_sig_identity) ?? null;
    releaseVerified = !!releaser && verifyAnswerRelease(releaser.pub, { storyId, interviewId: iv }, fromPgBytea(s.release_sig));
    // Once proven, kept (N-5): also after the interview is gone, its guest with it.
    if (releaseVerified) await d.kv.set(keptKey, true);
  }
  // P8-1 (eighth round): proven on the state of its day, it is countersigned once — so a
  // fresh device, for which that state has moved on, still finds it.
  if (releaseVerified && !readOnly && s.release_sig) {
    await ackRelease(d, ready, storyId, iv, s.answer_origin_sig, s.release_sig).catch(() => undefined);
  }
  // P8-1: else through a countersignature by someone this device trusts — for READING only
  // (like H-B): never to name holders or hand the key on. Not for a holder the origin names:
  // she keeps the private answer as hers rather than a read-only copy.
  const namedMe = [...named.values()].some((n) => n.userId === d.userId);
  // P11-6 (eleventh round): the release itself must be a real signature by the key it names —
  // a countersignature of junk bytes proves nothing. (Her role the countersigner checked.)
  const releaserKey = s.released_by && s.release_sig_identity ? await keyById(d, s.released_by, s.release_sig_identity) : null;
  const releaseSigned =
    !!releaserKey &&
    !!s.release_sig &&
    verifyAnswerRelease(releaserKey.pub, { storyId, interviewId: iv }, fromPgBytea(s.release_sig)) &&
    // P9-5 (§28): never a release by a key its account withdrew.
    !(await keyRevoked(d, releaserKey));
  if (!releaseVerified && !namedMe && s.released_at && s.release_sig && releaseSigned) {
    if ((await d.kv.get(readKeptKey)) === true || (await releaseAckedByTrusted(d, ready, store, storyId, iv, s.answer_origin_sig, s.release_sig))) {
      releaseVerified = true;
      readOnly = true;
      await d.kv.set(readKeptKey, true);
    }
  }
  return {
    interviewId: iv,
    named: readOnly ? new Map() : named,
    chooser: chooser.userId,
    recorder: recorder.userId,
    firstKeyCommit: toB64url(fromPgBytea(s.answer_first_key_commit)),
    originSig: s.answer_origin_sig,
    trusteeIdentity: readOnly ? null : (trustee?.identityId ?? null),
    trusteeUserId: readOnly ? null : (trustee?.userId ?? null),
    trusteeSignedHere: !readOnly && !!trustee && trusteeSignedHere,
    releaseVerified,
    releasers: [...new Set(releasers.filter((k): k is NamedKey => !!k).map((k) => k.userId))],
    readOnly,
  };
}

/** R6-5/§28: countersign a private answer's origin with my current key — once per device and key. */
async function ackOrigin(d: RingDeps, ready: VaultReady, storyId: string, interviewId: string, originSig: string): Promise<void> {
  const ackKey = `answer-origin-ack:${d.userId}:${storyId}:${ready.identityId}`;
  if (await d.kv.get(ackKey)) return;
  const sig = signAnswerOriginAck(ready.ak, { storyId, interviewId, originSig: fromPgBytea(originSig) });
  const { error } = await d.supabase.rpc("ack_answer_origin", { _story: storyId, _sig: toPgBytea(sig), _sig_identity: ready.identityId });
  if (!error) await d.kv.set(ackKey, true);
}

const releaseAckedKey = (userId: string, storyId: string) => `answer-release-acked:${userId}:${storyId}`;

/** P8-1: countersign a release this device verified — once per device and key. */
async function ackRelease(
  d: RingDeps,
  ready: VaultReady,
  storyId: string,
  interviewId: string,
  originSig: string,
  releaseSig: string,
): Promise<void> {
  const k = releaseAckedKey(d.userId, storyId);
  if ((await d.kv.get(k)) === ready.identityId) return;
  const sig = signAnswerReleaseAck(ready.ak, { storyId, interviewId, originSig: fromPgBytea(originSig), releaseSig: fromPgBytea(releaseSig) });
  const { error } = await d.supabase.rpc("ack_answer_release", { _story: storyId, _sig: toPgBytea(sig), _sig_identity: ready.identityId });
  if (!error) await d.kv.set(k, ready.identityId);
}

/**
 * P8-1: a countersignature of exactly this release by a key this device trusts
 * today (confirmed, or silently like H-B) — its own included.
 */
async function releaseAckedByTrusted(
  d: RingDeps,
  ready: VaultReady,
  store: TrustStore,
  storyId: string,
  interviewId: string,
  originSig: string,
  releaseSig: string,
  /** P10-3: only countersignatures of these people count (null: anyone this device trusts). */
  onlyFrom: ReadonlySet<string> | null = null,
): Promise<boolean> {
  const { data, error } = await d.supabase
    .from("answer_release_acks")
    .select("signer, signer_identity, sig")
    .eq("story_id", storyId);
  if (error) return false;
  const rs = fromPgBytea(releaseSig);
  const os = fromPgBytea(originSig);
  for (const a of (data ?? []) as { signer: string; signer_identity: string; sig: string }[]) {
    if (onlyFrom && !onlyFrom.has(a.signer)) continue;
    const k = confirmedKey(d, ready, store, a.signer, a.signer_identity) ?? silentKey(store, a.signer, a.signer_identity);
    if (k && verifyAnswerReleaseAck(k.pub, { storyId, interviewId, originSig: os, releaseSig: rs }, fromPgBytea(a.sig))) return true;
  }
  return false;
}

/**
 * P9-3/P9-4 (ninth round): released through a countersignature by someone this
 * device trusts — straight from the answer's row, also when its origin cannot be
 * proven here (the recorder's account is gone and this member never knew her) or
 * when this device is a named holder (who takes no read-only path in answerFacts).
 * For SHOWING it and for reading only; `recorder` is the owner of the origin's key,
 * the expected author of rows whose author column a deletion emptied.
 */
export async function releaseShownByAck(
  d: RingDeps,
  ready: VaultReady,
  storyId: string,
  storeIn?: TrustStore,
  /**
   * P10-3 (tenth round): for a holder (her origin is proven here) only countersignatures
   * of the holders it names or of my own account count, and only a release by one of
   * them — a member's word must not move a never released answer into my book.
   */
  holders: ReadonlySet<string> | null = null,
  /** P11-9 (eleventh round): with `holders`, the release must also be by one whose role allows it (F4/M2). */
  releasers: ReadonlySet<string> | null = null,
): Promise<{ recorder: string | null } | null> {
  const { data } = await d.supabase
    .from("stories")
    .select(
      "interview_id, answer_interview_id, private_answer, released_at, released_by, release_sig, release_sig_identity, answer_origin_sig, answer_origin_identity",
    )
    .eq("id", storyId)
    .maybeSingle();
  const s = data as {
    interview_id: string | null;
    answer_interview_id: string | null;
    private_answer: boolean | null;
    released_at: string | null;
    released_by: string | null;
    release_sig: string | null;
    release_sig_identity: string | null;
    answer_origin_sig: string | null;
    answer_origin_identity: string | null;
  } | null;
  const iv = s?.answer_interview_id ?? s?.interview_id ?? null;
  if (!s?.private_answer || !s.released_at || !s.release_sig || !s.answer_origin_sig || !iv) return null;
  if (!s.released_by || !s.release_sig_identity || (holders && !holders.has(s.released_by))) return null;
  if (releasers && !releasers.has(s.released_by)) return null;
  // P10-3: the release itself is a real signature by the key it names (an earlier one of hers
  // too) — never junk bytes someone countersigned.
  const releaser = await keyById(d, s.released_by, s.release_sig_identity);
  if (!releaser || !verifyAnswerRelease(releaser.pub, { storyId, interviewId: iv }, fromPgBytea(s.release_sig))) return null;
  // P9-5 (§28): a withdrawn key releases nothing, however it was countersigned.
  if (await keyRevoked(d, releaser)) return null;
  const store = storeIn ?? (await loadTrustStore(d.kv, d.userId));
  const onlyFrom = holders ? new Set([...holders, d.userId]) : null;
  if (!(await releaseAckedByTrusted(d, ready, store, storyId, iv, s.answer_origin_sig, s.release_sig, onlyFrom))) return null;
  return { recorder: s.answer_origin_identity ? await keyOwner(d, s.answer_origin_identity) : null };
}

/**
 * The signed origin of a private answer I record NOW (§16.2, fm/answer-origin/v2).
 * It names the narrator this device may name (H4: myself on the guest's device;
 * on a member's the guest it knows as such) — else „Nur für mich“ waits for a
 * compared safety code (F4: a recorder cannot leave her out) — and the chooser's
 * current trustee choice number (M1).
 */
export async function signAnswerOriginFor(
  d: RingDeps,
  ready: VaultReady,
  interviewId: string,
): Promise<
  | { storyId: string; sig: Bytes; narrator: { userId: string; identityId: string } | null; trusteeSeq: number; firstKeyCommit: Bytes }
  | { error: "narratorNotConfirmed" }
> {
  const n = await narratorToName(d, ready, interviewId);
  if (n.kind === "unconfirmed") return { error: "narratorNotConfirmed" };
  const narrator = n.kind === "ok" ? n.key : null;
  const chooser = narrator?.userId ?? d.userId;
  // R6-1: the number goes into the origin only after a signed sync of what my devices saw.
  const store = await syncTrustStore(d, ready);
  const { data: tr } = await d.supabase.from("interview_trustees").select("seq").eq("interview_id", interviewId).eq("chooser_id", chooser).maybeSingle();
  const trusteeSeq = Math.max(Number((tr as { seq?: number } | null)?.seq ?? 0), await seenSeq(d, store, interviewId, chooser));
  // P10-1: the answer's first key exists BEFORE its origin — its commitment is signed in it.
  const first = await newFirstAnswerKey();
  const body = {
    interviewId,
    recorder: d.userId,
    recorderIdentity: ready.identityId,
    narrator: narrator?.userId ?? "",
    narratorIdentity: narrator?.identityId ?? "",
    narratorFingerprint: narrator?.fingerprint ?? "",
    trusteeSeq,
    firstKeyCommit: first.commit,
  };
  // P11-2 to P11-4: the answer's id is its origin (answerIdFor) — made here, checked everywhere.
  const storyId = await answerIdFor(body);
  stageFirstAnswerKey(storyId, first.key);
  const sig = signAnswerOrigin(ready.ak, { storyId, ...body });
  return {
    storyId,
    sig,
    narrator: narrator ? { userId: narrator.userId, identityId: narrator.identityId } : null,
    trusteeSeq,
    firstKeyCommit: first.commit,
  };
}

/**
 * P9-8 (§28): the trustee choice of the interview's GUEST as this device can check it, like
 * step 2 of answerFacts — signed by her key of today (the guest this device knows as this
 * interview's, H4), with a number no lower than seen here, and accepted by exactly the key
 * it names (fm/answer-trustee-accept/v2). Not the server's `confirmed_at`.
 */
export async function guestTrusteeChoiceHolds(d: RingDeps, ready: VaultReady, interviewId: string, chooser: string): Promise<boolean> {
  const n = await narratorToName(d, ready, interviewId).catch(() => null);
  if (n?.kind !== "ok" || n.key.userId !== chooser || chooser === d.userId) return false;
  const store = await loadTrustStore(d.kv, d.userId);
  const chooserNow = await authorityOf(d, ready, store, n.key);
  const { data } = await d.supabase
    .from("interview_trustees")
    .select("trustee_id, trustee_identity, seq, sig, sig_identity, accept_sig, confirmed_at")
    .eq("interview_id", interviewId)
    .eq("chooser_id", chooser)
    .maybeSingle();
  const r = data as {
    trustee_id: string | null;
    trustee_identity: string | null;
    seq: number;
    sig: string | null;
    sig_identity: string | null;
    accept_sig: string | null;
    confirmed_at: string | null;
  } | null;
  if (!chooserNow || !r?.confirmed_at || !r.sig || !r.accept_sig || !r.trustee_id || !r.trustee_identity) return false;
  if (r.sig_identity !== chooserNow.identityId || r.trustee_id === chooser || r.seq < (await seenSeq(d, store, interviewId, chooser))) return false;
  const k = await keyById(d, r.trustee_id, r.trustee_identity);
  if (!k) return false;
  try {
    return (
      verifyAnswerTrustee(
        chooserNow.pub,
        { interviewId, seq: r.seq, trustee: k.userId, trusteeIdentity: k.identityId, fingerprint: k.fingerprint },
        fromPgBytea(r.sig),
      ) &&
      verifyAnswerTrusteeAccept(k.pub, { interviewId, chooser, seq: r.seq, trustee: k.userId, trusteeIdentity: k.identityId }, fromPgBytea(r.accept_sig))
    );
  } catch {
    return false;
  }
}

/**
 * Before „Nur für mich“ is offered (§16.2, H4): may this device name the
 * interview's guest as narrator right now? null: nothing to confirm (this is the
 * guest's own device, or there is no guest); otherwise the guest the server
 * lists and whether this device knows her as the guest, with her current key.
 */
export async function answerNarratorReady(
  d: RingDeps,
  ready: VaultReady,
  interviewId: string,
): Promise<{ guest: string; confirmed: boolean } | null> {
  const n = await narratorToName(d, ready, interviewId);
  if (n.kind === "none" || (n.kind === "ok" && n.key.userId === d.userId)) return null;
  return n.kind === "ok" ? { guest: n.key.userId, confirmed: true } : { guest: n.guest, confirmed: false };
}

/**
 * The people of an interview to compare safety codes with (§16.4, G2, R3-4):
 * each with the key the server names NOW — for comparing only, nothing is
 * trusted from here — and whether a human confirmed exactly that key here.
 */
export async function interviewCodePeople(
  d: RingDeps,
  userIds: string[],
  /** As the guest of this interview (H4): confirmed only once known here as exactly that. */
  guestOf?: string,
): Promise<{ userId: string; identityId: string; fingerprint: string; confirmed: boolean }[]> {
  const store = await loadTrustStore(d.kv, d.userId);
  const known = guestOf ? await knownGuestOf(d, guestOf, store) : null;
  const out: { userId: string; identityId: string; fingerprint: string; confirmed: boolean }[] = [];
  for (const userId of [...new Set(userIds)].filter((u) => u !== d.userId)) {
    const k = await currentKeyOf(d, userId).catch(() => null);
    if (!k) continue;
    const e = store.entries[userId];
    const asGuest = !guestOf || (!!known && known.userId === userId && known.identityId === k.identityId && known.fingerprint === k.fingerprint);
    out.push({
      userId,
      identityId: k.identityId,
      fingerprint: k.fingerprint,
      confirmed: confirmedHere(store, userId) && e.identityId === k.identityId && e.fingerprint === k.fingerprint && asGuest,
    });
  }
  return out;
}

/** Has this device ever proven this private answer's release? (N-5: kept, also once its interview is gone.) */
export async function answerReleaseVerified(d: RingDeps, ready: VaultReady, storyId: string): Promise<boolean> {
  if ((await d.kv.get(releasedKey(d.userId, storyId))) === true) return true;
  // H-B: to SHOW a released answer, a recorder trusted silently will do (read only).
  const facts = await answerFacts(d, ready, storyId, undefined, { forReading: true }).catch(() => null);
  if (facts?.releaseVerified === true) return true;
  // P9-3/P9-4: or a countersignature by someone this device trusts — showing only. P10-3: for
  // a holder only by the holders its origin names (or me), and only their release.
  const holders = facts && !facts.readOnly ? new Set([...facts.named.values()].map((n) => n.userId)) : null;
  // P11-9: and only a release by one whose role allows it.
  const releasers = holders && facts ? new Set(facts.releasers) : null;
  return !!(await releaseShownByAck(d, ready, storyId, undefined, holders, releasers).catch(() => null));
}

/** People whose current key a human confirmed on this device — the only ones it may name as trustee (§16.4, G2). */
export async function confirmedUserIds(d: RingDeps): Promise<Set<string>> {
  const store = await loadTrustStore(d.kv, d.userId);
  return new Set(Object.keys(store.entries).filter((u) => confirmedHere(store, u)));
}

/**
 * Which waiting people get a private answer's key without a card (§16): those its
 * origin and its trustee choice name — exactly that key, by fingerprint — and,
 * once its release is proven here, whoever this device would give the
 * interview's key (§16.5: the same rule, no counting of its own). Never a card
 * (N-1), never a change to the trust store beyond what that interview rule does.
 */
async function answerRecipients(
  d: RingDeps,
  ready: VaultReady,
  storyId: string,
  pending: PendingRow[],
  storeIn: TrustStore,
): Promise<{ store: TrustStore; ok: Map<string, PublicAccountKey> }> {
  let store = storeIn;
  const ok = new Map<string, PublicAccountKey>();
  let facts = await answerFacts(d, ready, storyId, store);
  if (!facts || facts.readOnly) return { store, ok };
  // P9-1: before the release only a holder the origin names hands its key on.
  if (!facts.releaseVerified && ![...facts.named.values()].some((n) => n.userId === d.userId)) return { store, ok };
  // R6-1: before the chooser's device gives her trustee the key on its own word,
  // a signed sync — another of my devices may have removed her meanwhile.
  let synced = true;
  if (facts.trusteeUserId && facts.trusteeSignedHere && pending.some((r) => r.user_id === facts!.trusteeUserId)) {
    store = await syncTrustStore(d, ready).catch(() => {
      synced = false; // without the sync: not to the trustee this time
      return store;
    });
    facts = await answerFacts(d, ready, storyId, store);
    if (!facts || facts.readOnly) return { store, ok };
  }
  for (const row of pending) {
    const n = facts.named.get(row.identity_id);
    const pub = pubOf(row);
    // R6-2: the answer's key only to a holder's key of today — never to a key that is no longer hers.
    if (!n?.authority || n.userId !== row.user_id || !verifySelf(pub, row.user_id, fromPgBytea(row.self_sig))) continue;
    // M1/R7-1/R7-2: the trustee — every key of hers — only from the device that signed her
    // choice in force, and only after a sync.
    if (row.user_id === facts.trusteeUserId && (!facts.trusteeSignedHere || !synced)) continue;
    if ((await fingerprint(pub)) === n.fingerprint) ok.set(row.identity_id, pub);
  }
  const rest = pending.filter((r) => !ok.has(r.identity_id));
  if (facts.releaseVerified && rest.length > 0) {
    const rule = await releasedAnswerRule(d, ready, storyId, facts.interviewId);
    if (rule) {
      const { scope, scopeId } = rule;
      const { data: state } = await d.supabase.from("key_scope_state").select("current_version").eq("scope", scope).eq("scope_id", scopeId).maybeSingle();
      const server = (state as { current_version?: number | null } | null)?.current_version ?? 0;
      const own = await loadScopeKeys(d, ready, scope, scopeId).catch(() => null);
      const v = Math.max(server, own ? Math.max(0, ...[...own.keys.keys()]) : 0);
      if (v > 0) {
        const allowed = await holdersOf(d, ready, scope, scopeId, v, rest.map(holderOf), store);
        for (const id of await scopeVouchedFor(d, ready, scope, scopeId, v, rest, store)) allowed.add(id);
        for (const row of rest) {
          const dec = await decideRelease(row, scope, scopeId, store, selfOf(d, ready), allowed);
          if (dec.kind !== "release") continue;
          store = dec.store;
          ok.set(row.identity_id, dec.pub);
        }
      }
    }
  }
  return { store, ok };
}

/**
 * §16.5: whose rule a RELEASED private answer's key follows — its interview's while
 * it exists; once it is deleted (the answer stays with the family, M3/answer_holder_is)
 * the family's (§28, point 3). P14-2 (fail closed): only the family one of MY devices
 * noted for this answer while its interview was visible (signed, synced trust store) —
 * and only if `stories.family_id` names the same one and this device holds that family's
 * key itself. Nothing noted: no family rule (a server could point the answer at another
 * family of mine). null: no rule here.
 */
async function releasedAnswerRule(
  d: RingDeps,
  ready: VaultReady,
  storyId: string,
  interviewId: string,
): Promise<{ scope: "interview" | "family"; scopeId: string } | null> {
  if (await noteAnswerFamily(d, storyId, interviewId)) return { scope: "interview", scopeId: interviewId };
  const noted = answerFamilyOf(await loadTrustStore(d.kv, d.userId), storyId);
  if (!noted || noted === ORIGIN_CONFLICT) return null;
  const { data: st } = await d.supabase.from("stories").select("family_id").eq("id", storyId).maybeSingle();
  const familyId = (st as { family_id?: string } | null)?.family_id ?? null;
  if (!familyId || familyId !== noted) return null;
  if ((await d.kv.get<boolean>(`held:${d.userId}:family:${familyId}`)) !== true) {
    const own = await loadScopeKeys(d, ready, "family", familyId).catch(() => null);
    if (!own || own.keys.size === 0) return null;
  }
  return { scope: "family", scopeId: familyId };
}

/**
 * P14-2: while the answer's interview (from its signed origin) is visible, note its family
 * for this answer in my signed trust store — once; a different one later makes it a conflict.
 * Returns whether the interview is visible now.
 */
async function noteAnswerFamily(d: RingDeps, storyId: string, interviewId: string): Promise<boolean> {
  const { data: iv } = await d.supabase.from("interviews").select("family_id").eq("id", interviewId).maybeSingle();
  const familyId = (iv as { family_id?: string } | null)?.family_id ?? null;
  if (!familyId) return false;
  const store = await loadTrustStore(d.kv, d.userId);
  if (answerFamilyOf(store, storyId) !== familyId) await mergeIntoTrustStore(d.kv, d.userId, withAnswerFamily(store, storyId, familyId));
  return true;
}

/**
 * Choose (or with null remove) MY trustee for an interview (G1, fm/answer-trustee/v1):
 * it applies to the answers I choose for — as their narrator, or as their
 * recorder without one. The next number per chooser, the trustee's current key —
 * which this device must know from its own check (§16.4, G2: compare the safety
 * code first), never the server's word for it.
 */
export async function chooseInterviewTrustee(
  d: RingDeps,
  ready: VaultReady,
  interviewId: string,
  currentSeq: number,
  trusteeUserId: string | null,
): Promise<{ ok: true } | { ok: false; error: string }> {
  const k = trusteeUserId ? await currentKeyOf(d, trusteeUserId) : null;
  if (trusteeUserId && !k) return { ok: false, error: "noKey" };
  if (k && !confirmedKey(d, ready, await loadTrustStore(d.kv, d.userId), k.userId, k.identityId)) {
    return { ok: false, error: "notTrusted" };
  }
  // N-a (seventh round): the next number is mine to work out — after a sync, never below what my
  // devices saw. A server showing a lower one is refused: otherwise my own devices would ignore this choice.
  const store = await syncTrustStore(d, ready);
  const seen = await seenSeq(d, store, interviewId, d.userId);
  if (currentSeq < seen) return { ok: false, error: "staleChoice" };
  const seq = Math.max(currentSeq, seen) + 1;
  const sig = signAnswerTrustee(ready.ak, {
    interviewId,
    seq,
    trustee: trusteeUserId ?? "",
    trusteeIdentity: k?.identityId ?? "",
    fingerprint: k?.fingerprint ?? "",
  });
  const { error } = await d.supabase.rpc("set_interview_trustee", {
    _interview: interviewId,
    _trustee: trusteeUserId,
    _trustee_identity: k?.identityId ?? null,
    _seq: seq,
    _sig: toPgBytea(sig),
    _sig_identity: ready.identityId,
  });
  if (error) return { ok: false, error: error.message ?? "error" };
  await d.kv.set(signedChoiceKey(d.userId, interviewId), { seq, trustee: trusteeUserId } satisfies SignedChoice);
  await noteSeq(d, interviewId, d.userId, seq);
  // R6-1: my other devices learn the new number with the next signed sync — now.
  await syncTrustStore(d, ready).catch(() => undefined);
  return { ok: true };
}

/**
 * Say yes as the chosen trustee of `chooser` (M5, fm/answer-trustee-accept/v2):
 * with the key the choice names — a newer key of mine means they choose again.
 */
export async function acceptTrusteeChoice(
  d: RingDeps,
  ready: VaultReady,
  interviewId: string,
  chooser: string,
): Promise<{ ok: true } | { ok: false; error: string }> {
  const { data } = await d.supabase
    .from("interview_trustees")
    .select("trustee_id, trustee_identity, seq")
    .eq("interview_id", interviewId)
    .eq("chooser_id", chooser)
    .maybeSingle();
  const r = data as { trustee_id: string | null; trustee_identity: string | null; seq: number } | null;
  if (!r || r.trustee_id !== d.userId || r.trustee_identity !== ready.identityId) return { ok: false, error: "notForThisKey" };
  const sig = signAnswerTrusteeAccept(ready.ak, { interviewId, chooser, seq: r.seq, trustee: d.userId, trusteeIdentity: ready.identityId });
  const { error } = await d.supabase.rpc("answer_interview_trustee", { _interview: interviewId, _chooser: chooser, _accept: true, _sig: toPgBytea(sig) });
  return error ? { ok: false, error: error.message ?? "error" } : { ok: true };
}

/** Release a private answer to its interview (F4, fm/answer-release/v1), then hand its key on. */
export async function releasePrivateAnswer(
  d: RingDeps,
  ready: VaultReady,
  storyId: string,
  interviewId: string,
): Promise<{ ok: true } | { ok: false; error: string }> {
  const sig = signAnswerRelease(ready.ak, { storyId, interviewId });
  const { error } = await d.supabase.rpc("release_private_answer", { _story: storyId, _sig: toPgBytea(sig), _sig_identity: ready.identityId });
  if (error) return { ok: false, error: error.message ?? "error" };
  await releasePending(d, ready, "answer", storyId).catch(() => undefined);
  return { ok: true };
}

// --- Opening my envelopes -----------------------------------------------------------

type EnvelopeRow = {
  version: number;
  enc: string;
  ct: string;
  sender: string;
  sender_identity: string;
  sig: string;
};

export type UntrustedSender = { userId: string; identityId: string; fingerprint: string };
export type ScopeKeys = {
  keys: Map<number, Bytes>;
  /** The version to write with — null when none is complete, the server turned it back, or it came only through an old key. */
  current: number | null;
  untrustedSenders: UntrustedSender[];
  /** Versions opened only through a person's EARLIER key: for reading, never for writing or passing on (K-05). */
  readOnly: Set<number>;
  /** Scope `answer`: its recorder as the origin proves her (P8-4) — null when the origin does not hold here. */
  answerRecorder?: string | null;
};

// --- What this device has seen of a scope (S-04/K-05, 17.10.2026) -------------------
//
// Per scope, kept on the device: the highest version ever reported as current,
// and a fingerprint of each version's key. A server reporting a LOWER current
// version (a rollback, or a restored database) gets no write; a SECOND, other
// key for a version already seen is refused (a relabelled or re-made version).

// `held`: the highest version this device has used as current with a key of its
// own (not only read). A version above it (a rotation still waiting) never opens
// through an earlier key — that key may be a thief's (P15-1/P15-2, 04.12.2026).
// `opened`: the same for a private answer, read only included — before its release
// a holder's device only reads, so `held` never moves there (P15, 05.12.2026).
type KeyMemory = { high: number; commits: Record<string, string>; held?: number; opened?: number };
/**
 * P10-1: first keys of private answers whose origin was just signed, until their
 * version 1 is made — in memory only (a reload in between drops the answer, like
 * any failed seal). Tests stage theirs the same way.
 */
const stagedFirstKeys = new Map<string, { key: Bytes; at: number }>();
/**
 * P11-8: a first key whose answer never got its version 1 is dropped after this long.
 * §27: an hour — between origin and version 1 lie only requests, but Android may pause
 * the app mid-save; a failed insert drops its key at once (dropFirstAnswerKey).
 */
const STAGED_FIRST_KEY_MS = 60 * 60 * 1000;
export function stageFirstAnswerKey(storyId: string, key: Bytes): void {
  const now = Date.now();
  for (const [id, s] of stagedFirstKeys) if (now - s.at > STAGED_FIRST_KEY_MS) stagedFirstKeys.delete(id);
  stagedFirstKeys.set(storyId, { key, at: now });
}

/** §27: the answer's row did not get in — its staged first key goes now, not after the hour. */
export function dropFirstAnswerKey(storyId: string): void {
  stagedFirstKeys.delete(storyId);
}

/** P12-2 (twelfth round): a staged first key, only while it is fresh — an expired one is dropped here too. */
function stagedFirstKey(storyId: string): Bytes | undefined {
  const s = stagedFirstKeys.get(storyId);
  if (s && Date.now() - s.at > STAGED_FIRST_KEY_MS) {
    stagedFirstKeys.delete(storyId);
    return undefined;
  }
  return s?.key;
}

/**
 * P10-1: a private answer's first key and its commitment (which goes into the origin).
 * P11-2 (eleventh round): the commitment names no answer — the answer's id is derived
 * FROM it (answerIdFor), so the key is staged only once that id exists.
 */
export async function newFirstAnswerKey(): Promise<{ key: Bytes; commit: Bytes }> {
  const key = generateContentKey();
  return { key, commit: await firstAnswerKeyCommit(key) };
}

/** The commitment of a private answer's first key: bound to the answer through its id, which hashes it. */
export async function firstAnswerKeyCommit(raw: Bytes): Promise<Bytes> {
  const digest = await globalThis.crypto.subtle.digest(
    "SHA-256",
    encodeFields("fm/answer-first-key/v1", raw) as Uint8Array<ArrayBuffer>,
  );
  return new Uint8Array(digest) as Bytes;
}

const memoryKey = (userId: string, scope: KeyScope, scopeId: string) => `keyver:${userId}:${scope}:${scopeId}`;

async function keyCommitBytes(scope: KeyScope, scopeId: string, version: number, raw: Bytes): Promise<Bytes> {
  const digest = await globalThis.crypto.subtle.digest(
    "SHA-256",
    encodeFields("fm/key-commit/v1", scope, scopeId, version, raw) as Uint8Array<ArrayBuffer>,
  );
  return new Uint8Array(digest) as Bytes;
}

async function keyCommit(scope: KeyScope, scopeId: string, version: number, raw: Bytes): Promise<string> {
  return toB64url(await keyCommitBytes(scope, scopeId, version, raw));
}

/**
 * Publish the commitment of a version this device made (0170, S-07, P3-5):
 * recipients take only a key that matches it. Best effort — a version without
 * one is read by the older rule (the creator's envelope wins a conflict).
 */
async function publishKeyCommit(d: RingDeps, ready: VaultReady, scope: KeyScope, scopeId: string, version: number, raw: Bytes) {
  try {
    const commit = await keyCommitBytes(scope, scopeId, version, raw);
    const sig = signKeyCommit(ready.ak, { scope, scopeId, version, commit });
    const { error } = await d.supabase.rpc("e2e_set_key_commit", {
      _scope: scope,
      _scope_id: scopeId,
      _version: version,
      _commit: toPgBytea(commit),
      _sig: toPgBytea(sig),
      _identity: ready.identityId,
    });
    if (error && !/no version of yours/.test(error.message ?? "")) console.warn("key commit not stored:", error.message);
  } catch (e) {
    console.warn("key commit not stored:", e);
  }
}

type VersionInfo = {
  version: number;
  created_by: string | null;
  commit: string | null;
  commit_sig: string | null;
  commit_identity: string | null;
};

/**
 * KP-05 (Klickprobe 26.10.2026): before the fix, a device could fall back to a
 * key the person had moved away from. Such an entry gets back the key this
 * device had adopted last — fetched by its fingerprint, which comes from this
 * device, so the server cannot choose it. No such entry: no query.
 */
async function healRolledBack(d: RingDeps, store: TrustStore): Promise<TrustStore> {
  let next = store;
  for (const [userId, e] of Object.entries(store.entries)) {
    const target = rolledBackTo(e);
    if (!target) continue;
    const { data } = await d.supabase
      .from("user_identity_keys")
      .select("id, user_id, x25519_pub, ed25519_pub, self_sig")
      .eq("user_id", userId);
    for (const row of (data ?? []) as IdentityRow[]) {
      const pub = pubOf(row);
      if (row.user_id !== userId || (await fingerprint(pub)) !== target) continue;
      if (!verifySelf(pub, userId, fromPgBytea(row.self_sig))) continue;
      next = restoreRolledBack(next, userId, {
        identityId: row.id,
        x25519Pub: toB64url(pub.x25519Pub),
        edPk: toB64url(pub.edPk),
        fingerprint: target,
      });
      break;
    }
  }
  return next === store ? store : mergeIntoTrustStore(d.kv, d.userId, next);
}

/**
 * Every version of the scope's key I can open.
 *
 * Pass 1 accepts only senders this device already trusts. A sender's OLD key
 * (fingerprint in `previous`, from before a rescue) counts only for versions
 * older than the current one: what they sealed back then stays readable, but a
 * thief of their old device cannot, together with the server, bring in a key
 * for the current or a newer version (12.10.2026, finding h).
 *
 * Pass 2 runs ONLY for a newcomer (pass 1 found nothing at all): senders never
 * seen before are taken on first use and remembered — there is nothing to
 * compare against yet (design §10.3; the safety code is the answer there).
 *
 * Everyone else NEVER accepts an unknown sender, not even for one call: a
 * server could plant an invented member with an envelope for a version this
 * device does not have yet — and if that version is current, new content would
 * be encrypted under the server's key. Such senders come back as
 * `untrustedSenders` for a human to confirm (confirmPerson, reason "sender").
 */
export async function loadScopeKeys(
  d: RingDeps,
  ready: VaultReady,
  scope: KeyScope,
  scopeId: string,
): Promise<ScopeKeys> {
  const [{ data: envs, error: e1 }, { data: st, error: e2 }, { data: vers }] = await Promise.all([
    d.supabase
      .from("key_envelopes")
      .select("version, enc, ct, sender, sender_identity, sig")
      .eq("scope", scope)
      .eq("scope_id", scopeId)
      .eq("recipient_identity", ready.identityId),
    d.supabase.from("key_scope_state").select("current_version").eq("scope", scope).eq("scope_id", scopeId).maybeSingle(),
    // Without 0170 the columns are missing: then every version reads by the older rule.
    d.supabase
      .from("key_versions")
      .select("version, created_by, commit, commit_sig, commit_identity")
      .eq("scope", scope)
      .eq("scope_id", scopeId),
  ]);
  if (e1) throw e1;
  if (e2) throw e2;
  const versionInfo = new Map(((vers ?? []) as VersionInfo[]).map((v) => [v.version, v]));
  // A profile picture's key comes from its person and nobody else (E3.6):
  // another holder could only hand on what that person sealed, and accepting
  // them would let a forged member slip in a picture under someone's name.
  const stored = await healRolledBack(d, await loadTrustStore(d.kv, d.userId));
  // H2 (review round 4, 01.12.2026): before its release, a private answer's key
  // comes ONLY from the holders its origin names — a member this device trusts
  // (even the owner) who is none must not slip in a version it then writes
  // under. Exactly the named key, by fingerprint; no vouch, no first use, no card.
  let answerNamed: AnswerNamed | null = null;
  // H-B: a released answer whose origin this device can only read (recorder trusted silently).
  let answerReadOnly = false;
  let answerRecorder: string | null = null;
  // P10-1: the first key's commitment from the origin, and whether to pin it (M-2) once matched.
  let answerFirstCommit: string | null = null;
  let answerPin: string | null = null;
  // P14-2: the interview its signed origin names (for the family noted with the pin).
  let answerInterview: string | null = null;
  // P10-4: the read-only path through a countersignature leaves no trace on this device.
  let traceless = false;
  if (scope === "answer") {
    const facts = await answerFacts(d, ready, scopeId, stored, { forReading: true }).catch(() => null);
    answerRecorder = facts?.recorder ?? null;
    answerFirstCommit = facts?.firstKeyCommit ?? null;
    const pinnedOrigin = (await d.kv.get<string>(`answer-origin:${d.userId}:${scopeId}`)) ?? originOf(stored, scopeId);
    // §28 (V5): also a family device the origin does not name, once it proved the release —
    // it then keeps the origin when the recorder starts over (and takes her earlier key for it).
    if (
      facts &&
      !facts.readOnly &&
      !pinnedOrigin &&
      (facts.releaseVerified || [...facts.named.values()].some((n) => n.userId === d.userId))
    ) {
      answerPin = facts.originSig;
      answerInterview = facts.interviewId;
    }
    // P9-4: an origin this device cannot prove (its recorder's account is gone, never known
    // here), released by a countersignature someone trusted here gave — read only, like H-B.
    // P10-4: never on a device that pinned an origin — that one knows better.
    const shown = facts || pinnedOrigin ? null : await releaseShownByAck(d, ready, scopeId, stored).catch(() => null);
    if (shown) {
      answerReadOnly = true;
      traceless = true;
      answerRecorder = shown.recorder;
    } else if (!facts?.releaseVerified) answerNamed = facts && !facts.readOnly ? facts.named : new Map();
    else answerReadOnly = facts.readOnly;
  }
  const isMe = (user: string | null | undefined, identity: string | null | undefined) => user === d.userId && identity === ready.identityId;
  // P9-1: before its release, even my OWN envelope and version of a private answer count
  // only when its origin names me — else a forged origin makes my device a courier.
  const meNamed = !answerNamed || [...answerNamed.values()].some((n) => n.userId === d.userId);
  const namedHolder = (user: string | null | undefined, identity: string | null | undefined) =>
    !answerNamed || (meNamed && isMe(user, identity)) || (!!identity && answerNamed.get(identity)?.userId === user);
  // A profile picture's key comes from its person and nobody else (E3.6):
  // another holder could only hand on what that person sealed, and accepting
  // them would let a forged member slip in a picture under someone's name.
  const rows = ((envs ?? []) as EnvelopeRow[])
    .filter((r) => scope !== "avatar" || r.sender === scopeId)
    .filter((r) => namedHolder(r.sender, r.sender_identity));
  const currentVersion = (st as { current_version: number | null } | null)?.current_version ?? null;
  const memKey = memoryKey(d.userId, scope, scopeId);
  const mem: KeyMemory = (await d.kv.get<KeyMemory>(memKey)) ?? { high: 0, commits: {} };
  const keys = new Map<number, Bytes>();
  const readOnly = new Set<number>();
  const identities = new Map<string, IdentityRow | null>();
  // Every key each version opened to, with its sender (S-07: there may be more than one).
  const candidates = new Map<number, { raw: Bytes; sender: string; oldKey: boolean }[]>();

  async function identity(id: string): Promise<IdentityRow | null> {
    if (!identities.has(id)) {
      const { data, error } = await d.supabase
        .from("user_identity_keys")
        .select("id, user_id, x25519_pub, ed25519_pub, self_sig")
        .eq("id", id)
        .maybeSingle();
      if (error) throw error;
      identities.set(id, (data as IdentityRow | null) ?? null);
    }
    return identities.get(id)!;
  }

  async function tryOpen(r: EnvelopeRow, senderPub: PublicAccountKey, oldKey = false): Promise<boolean> {
    try {
      const raw = await openEnvelope({
          envelope: {
            scope,
            scopeId,
            version: r.version,
            recipient: d.userId,
            enc: fromPgBytea(r.enc),
            ct: fromPgBytea(r.ct),
            sender: r.sender,
            sig: fromPgBytea(r.sig),
          },
          me: d.userId,
          myAk: ready.ak,
          senderPub,
        });
      if (!keys.has(r.version)) keys.set(r.version, raw);
      candidates.set(r.version, [...(candidates.get(r.version) ?? []), { raw, sender: r.sender, oldKey }]);
      return true;
    } catch {
      return false; // a bad envelope is skipped; another sender may have one
    }
  }

  // A first-use key counts only in the scope it was taken in (P11-7). A profile
  // picture's key comes from its own person anyway, and is never taken on first use.
  const tag = tofuScopeOf(scope, scopeId);
  const trustedHere = (s: TrustStore, userId: string) => {
    const e = s.entries[userId];
    return scope === "avatar" ? e : trustedIn(e, tag) ? e : undefined;
  };

  // Pass 1: trusted senders (and myself) — EVERY envelope, not just the first
  // that opens: two senders may have sealed different keys (S-07). A first use
  // from elsewhere is handled like a sender new to this device.
  const unknown: { r: EnvelopeRow; idRow: IdentityRow }[] = [];
  const changed: { r: EnvelopeRow; idRow: IdentityRow }[] = [];
  for (const r of rows) {
    if (r.sender === d.userId && r.sender_identity === ready.identityId) {
      await tryOpen(r, { x25519Pub: ready.ak.x25519Pub, edPk: ready.ak.edPk });
      continue;
    }
    const idRow = await identity(r.sender_identity);
    if (!idRow || idRow.user_id !== r.sender) continue;
    const pub = pubOf(idRow);
    const fp = await fingerprint(pub);
    if (answerNamed) {
      // Named by the answer's signed statements: exactly that key, nothing else.
      const n = answerNamed.get(r.sender_identity);
      if (n?.fingerprint !== fp) continue;
      if (n.authority) await tryOpen(r, pub);
      // R6-2: a key that is no longer hers (a stolen old device) — what it sealed before, read only, like K-05.
      // …and the version this device already opened before (its key is in the version memory, so no
      // other key for it is ever taken — not a thief's).
      // §28 (P9-5): …and version 1 from any key the origin names: its key is the one the origin
      // committed to (checked below), so no other key can come in this way — a holder's fresh
      // device keeps the answer after the recorder withdrew her key on deleting her account.
      else if (
        (currentVersion !== null && r.version < currentVersion && (mem.high === 0 || r.version <= mem.high)) ||
        // P15 (05.12.2026): …but never a rotation that was still waiting when this device opened it.
        (!!mem.commits[String(r.version)] && r.version <= (mem.opened ?? 0)) ||
        (r.version === 1 && !!answerFirstCommit)
      )
        await tryOpen(r, pub, true);
      continue;
    }
    const entry = trustedHere(stored, r.sender);
    // Unknown or changed senders only matter for a version still without a key.
    if (keys.has(r.version) && (!entry || (entry.fingerprint !== fp && !entry.previous.includes(fp)))) continue;
    // An earlier key only for versions older than the current one AND not newer
    // than what this device has ever seen as current — and only to read (K-05).
    // Also a version this device already held as current (its key is in the
    // version memory, so no other key for it is ever taken): else a member who
    // confirms the new key of the current version's creator loses that version —
    // and nobody is left to hand it to the creator's new key (§28, 04.12.2026).
    // Never a rotation that was still waiting (`held`), and not for a profile
    // picture: initials until the person uploads a new one (KP-05).
    // §28 (K-05 after the release): a private answer goes this way with every version
    // this device already opened — before its release it is read only, so never `held`.
    // Else a holder who confirms the sender's new key by code loses the current version.
    // P15 (05.12.2026): there too only up to the highest version opened as current (`opened`) —
    // a rotation the thief's device began (and this one opened while it waited) stays shut.
    const seenBefore = !!mem.commits[String(r.version)];
    const oldKeyForOldVersion =
      ((currentVersion !== null && r.version < currentVersion && (mem.high === 0 || r.version <= mem.high)) ||
        (scope === "answer" ? seenBefore && r.version <= (mem.opened ?? 0) : scope !== "avatar" && r.version <= (mem.held ?? 0) && seenBefore)) &&
      !!entry?.previous.includes(fp);
    if (entry && entry.fingerprint === fp) await tryOpen(r, pub);
    else if (entry && oldKeyForOldVersion) await tryOpen(r, pub, true);
    else if (!entry) unknown.push({ r, idRow });
    // A key the person moved away from (rescue): only the read above, never
    // adopted again — not even through my own vouch from back then (KP-05).
    else if (entry.previous.includes(fp)) continue;
    else changed.push({ r, idRow }); // a KNOWN person with a DIFFERENT key: only if vouched for
  }

  // Pass 1b: senders new to this device, or with a new key, that someone this
  // device trusts has confirmed (0148) — adopted, then opened like pass 1.
  // Never for a private answer, also not once released (P11-7, §24): a sender
  // the server makes up there would end up in this device's list.
  let store = stored;
  if (scope !== "answer" && unknown.length + changed.length > 0) {
    store = await adoptVouched(
      d,
      ready,
      stored,
      [...unknown, ...changed].map(({ idRow }) => ({
        userId: idRow.user_id,
        identityId: idRow.id,
        pub: pubOf(idRow),
        selfSig: fromPgBytea(idRow.self_sig),
      })),
      { scope, scopeId, version: currentVersion },
    );
    if (store !== stored) {
      await mergeIntoTrustStore(d.kv, d.userId, store);
      // Every envelope, as in pass 1 — a conflict must be seen (S-07).
      for (const { r, idRow } of [...unknown, ...changed]) {
        const pub = pubOf(idRow);
        if (trustedHere(store, r.sender)?.fingerprint === (await fingerprint(pub))) await tryOpen(r, pub);
      }
    }
  }
  const stillUnknown = unknown.filter(({ r }) => !trustedHere(store, r.sender));

  // Pass 2: newcomer only — and never for a profile picture: seeing someone's
  // picture must not be how this device first comes to trust their key. Since
  // 18.10.2026 (S-02, P1-3) "newcomer" means: this device has never held this
  // scope's key, AND its account key was made here as the person's first one.
  // A device that took its key over (pairing, recovery, passkey) or started
  // over trusts nobody on first use — its trust comes from my other devices
  // (signed sync) or from a human (cards).
  const untrustedSenders: UntrustedSender[] = [];
  const beforePass2 = store;
  const heldKey = `held:${d.userId}:${scope}:${scopeId}`;
  const newcomer =
    keys.size === 0 && !(await d.kv.get<boolean>(heldKey)) && (await akOriginOf(d.kv, d.userId)) !== "later";
  if (scope === "avatar" || scope === "answer") {
    // Unknown person: initials instead of a picture, nothing to confirm. A
    // private answer: before its release only its named holders (above), after
    // it only senders this device already trusts — no first use, no card (P11-7, §24).
  } else if (newcomer) {
    // Every envelope, as in pass 1: with two senders for one version, the
    // commitment (or the creator) must pick — not whichever came first (S-07).
    for (const { r, idRow } of stillUnknown) {
      // Taken on first use — marked so: it opens this envelope, but never earns
      // a silent release or counts as a voucher anywhere (S-18), and opens
      // envelopes only in this scope (P11-7). A first use from elsewhere with
      // the same key gets this scope added.
      const seen = await observe(
        store,
        { userId: r.sender, identityId: idRow.id, pub: pubOf(idRow), selfSig: fromPgBytea(idRow.self_sig) },
        new Date(),
        "tofu",
        tag,
      );
      if (seen.status !== "new" && seen.status !== "known") continue;
      if (await tryOpen(r, pubOf(idRow))) store = withTofuScope(seen.store, r.sender, tag);
    }
    if (store !== beforePass2) await mergeIntoTrustStore(d.kv, d.userId, store);
  } else {
    for (const { r, idRow } of stillUnknown) {
      if (keys.has(r.version) || untrustedSenders.some((u) => u.identityId === idRow.id)) continue;
      untrustedSenders.push({ userId: r.sender, identityId: idRow.id, fingerprint: await fingerprint(pubOf(idRow)) });
    }
  }
  // Several keys for one version (S-07, P3-5): the creator's signed commitment
  // decides; without one (versions from before 0170), a single key is taken,
  // and of several different ones only the creator's — otherwise none.
  // P10-1: a private answer's FIRST key is exactly the one its origin committed to — checked
  // against the key this device opens, never against a row of the server. My OWN envelope
  // of version 1 with another key means the origin is not the one I recorded under: forged.
  let originForged = false;
  if (scope === "answer" && answerFirstCommit) {
    const firsts = candidates.get(1) ?? [];
    const matching: typeof firsts = [];
    for (const c of firsts) {
      if (toB64url(await firstAnswerKeyCommit(c.raw)) === answerFirstCommit) matching.push(c);
      else if (c.sender === d.userId) originForged = true;
    }
    if (matching.length > 0) candidates.set(1, matching);
    // P11-1/P11-2 (eleventh round): no first key that matches the origin — then no key at
    // all. Every holder has version 1 and hands it on with the rest; a later version
    // without it is the server's (or a forger's) chain, and nothing here is held or pinned.
    else originForged = true;
  }
  if (originForged) {
    // Nothing named, nothing pinned, nothing remembered: this device is no courier for it.
    return { keys: new Map(), current: null, untrustedSenders: [], readOnly: new Set(), answerRecorder: null };
  }
  for (const [v, cands] of candidates) {
    const info = versionInfo.get(v);
    // P10-1: version 1 of a private answer is decided above, by the origin's commitment.
    if (scope === "answer" && answerFirstCommit && v === 1) {
      keys.set(v, cands[0].raw);
      if (cands.every((c) => c.oldKey)) readOnly.add(v);
      else readOnly.delete(v);
      continue;
    }
    // H2/H3: a private answer's version only from a named holder (or me) — its creator and its commitment.
    // N-3: my own version whose commitment did not get through stays mine (it is published below).
    const ownWithoutCommit = meNamed && !!info && info.created_by === d.userId && !info.commit_identity;
    if (answerNamed && (!info || (!ownWithoutCommit && !namedHolder(info.created_by, info.commit_identity ?? null)))) {
      keys.delete(v);
      readOnly.delete(v);
      continue;
    }
    const commit = await usableCommit(info, v);
    let chosen: Bytes | null = null;
    if (commit) {
      for (const c of cands) {
        if (toB64url(await keyCommitBytes(scope, scopeId, v, c.raw)) === commit) chosen = c.raw;
      }
    } else {
      const distinct = new Map<string, { raw: Bytes; sender: string; oldKey: boolean }[]>();
      for (const c of cands) {
        const k = await keyCommit(scope, scopeId, v, c.raw);
        distinct.set(k, [...(distinct.get(k) ?? []), c]);
      }
      if (distinct.size === 1) chosen = cands[0].raw;
      else chosen = cands.find((c) => info?.created_by && c.sender === info.created_by)?.raw ?? null;
    }
    if (chosen) {
      keys.set(v, chosen);
      // Read only if this key came ONLY through a sender's earlier key (K-05).
      const same = await keyCommit(scope, scopeId, v, chosen);
      const via = [];
      for (const c of cands) if ((await keyCommit(scope, scopeId, v, c.raw)) === same) via.push(c);
      if (via.every((c) => c.oldKey)) readOnly.add(v);
      else readOnly.delete(v);
    } else {
      keys.delete(v);
      readOnly.delete(v);
    }
  }

  /**
   * The commitment of version v as base64url, if there is one this device may
   * go by: signed by the version's creator with a key this device knows (or by
   * itself). One that does not verify against a known key is dropped — the
   * version then reads by the older rule. One from a creator this device has
   * no key for still filters (it can only refuse keys, never bring one in).
   */
  async function usableCommit(info: VersionInfo | undefined, v: number): Promise<string | null> {
    if (!info?.commit || !info.commit_sig || !info.commit_identity || !info.created_by) return null;
    let commitBytes: Bytes;
    try {
      commitBytes = fromPgBytea(info.commit);
    } catch {
      return null;
    }
    let pub: PublicAccountKey | null = null;
    if (info.commit_identity === ready.identityId) pub = { x25519Pub: ready.ak.x25519Pub, edPk: ready.ak.edPk };
    else {
      const idRow = await identity(info.commit_identity);
      if (idRow && idRow.user_id === info.created_by) {
        const candidate = pubOf(idRow);
        const fp = await fingerprint(candidate);
        const entry = store.entries[info.created_by];
        if (entry && (entry.fingerprint === fp || entry.previous.includes(fp))) pub = candidate;
      }
    }
    if (pub && !verifyKeyCommit(pub, { scope, scopeId, version: v, commit: commitBytes }, fromPgBytea(info.commit_sig))) {
      return null;
    }
    return toB64url(commitBytes);
  }

  // A version I made whose commitment is missing (the founding version, or one
  // from before 0170): published now, from the key in my own envelope.
  for (const [v, cands] of candidates) {
    const info = versionInfo.get(v);
    if (!info || info.commit || info.created_by !== d.userId || readOnly.has(v)) continue;
    const own = cands.find((c) => c.sender === d.userId);
    if (own && keys.get(v) === own.raw) await publishKeyCommit(d, ready, scope, scopeId, v, own.raw);
  }

  // The version memory: a second, other key for a version seen before is refused.
  for (const [v, raw] of keys) {
    const c = await keyCommit(scope, scopeId, v, raw);
    const seen = mem.commits[String(v)];
    if (seen && seen !== c) keys.delete(v);
    else if (!readOnly.has(v)) mem.commits[String(v)] = c;
  }
  // H-B: read only — this device writes under no key of an answer whose origin it cannot prove.
  if (answerReadOnly) for (const v of keys.keys()) readOnly.add(v);
  // P15: the current version opened here (read only too) — not merely named current by the server.
  if (scope === "answer" && currentVersion !== null && currentVersion >= mem.high && keys.has(currentVersion)) {
    mem.opened = Math.max(mem.opened ?? 0, currentVersion);
  }
  let current = currentVersion;
  if (current !== null && current < mem.high) current = null; // turned back: no write
  else if (current !== null) mem.high = Math.max(mem.high, current);
  if (current !== null && readOnly.has(current)) current = null;
  // H-B/P9-4: read only means no version to write under — also before any key arrived.
  if (answerReadOnly) current = null;
  if (current !== null && keys.has(current)) mem.held = Math.max(mem.held ?? 0, current);
  // P10-4: the read-only path through a countersignature remembers nothing — a key it
  // took must never keep out the real one later.
  if (traceless) return { keys, current, untrustedSenders, readOnly, answerRecorder };
  await d.kv.set(memKey, mem);
  // M-2/P10-1: pinned only now — the first key this device opened matches the origin's commitment.
  if (answerPin && answerFirstCommit && keys.has(1)) {
    await d.kv.set(`answer-origin:${d.userId}:${scopeId}`, answerPin);
    // P14-2: the family its interview belongs to, while visible — with the same signed sync below.
    if (answerInterview) await noteAnswerFamily(d, scopeId, answerInterview).catch(() => false);
    // …and for my other devices: a fresh one learns the real origin with the next signed sync.
    await mergeIntoTrustStore(d.kv, d.userId, withAnswerOrigin(await loadTrustStore(d.kv, d.userId), scopeId, answerPin));
    await syncTrustStore(d, ready).catch(() => undefined);
  }
  // Held once: never a newcomer here again, whatever the server leaves out later.
  if (keys.size > 0 && scope !== "avatar") await d.kv.set(heldKey, true);
  await sendReceipts(d, ready, scope, scopeId, [...keys.keys()]);
  return { keys, current, untrustedSenders, readOnly, ...(scope === "answer" ? { answerRecorder } : {}) };
}

/**
 * Tell the others this device opened and checked these versions (0170): the
 * waiting lists go by it, so a junk envelope from someone else no longer makes
 * me look served. Once per version and device; best effort. The receipt is
 * per identity, the mark per device: a fresh device store sends again, and
 * ON CONFLICT DO NOTHING keeps that from a 409 per version in the console.
 */
async function sendReceipts(d: RingDeps, ready: VaultReady, scope: KeyScope, scopeId: string, versions: number[]) {
  for (const v of versions) {
    const mark = `rcpt:${d.userId}:${ready.identityId}:${scope}:${scopeId}:${v}`;
    if (await d.kv.get<boolean>(mark)) continue;
    const { error } = await d.supabase.from("key_receipts").upsert(
      {
        scope,
        scope_id: scopeId,
        version: v,
        recipient: d.userId,
        recipient_identity: ready.identityId,
      },
      { onConflict: "scope,scope_id,version,recipient_identity", ignoreDuplicates: true },
    );
    if (!error) await d.kv.set(mark, true);
  }
}

// --- Sealing ----------------------------------------------------------------------------

async function insertEnvelope(
  d: RingDeps,
  ready: VaultReady,
  scope: KeyScope,
  scopeId: string,
  version: number,
  key: Bytes,
  recipient: { userId: string; identityId: string; pub: PublicAccountKey },
) {
  const env = await sealEnvelope({
    scope,
    scopeId,
    version,
    contentKey: key,
    recipient: recipient.userId,
    recipientPub: recipient.pub,
    sender: d.userId,
    senderAk: ready.ak,
  });
  const { error } = await d.supabase.from("key_envelopes").insert({
    scope,
    scope_id: scopeId,
    version,
    recipient: recipient.userId,
    recipient_identity: recipient.identityId,
    enc: toPgBytea(env.enc),
    ct: toPgBytea(env.ct),
    sender: d.userId,
    sender_identity: ready.identityId,
    sig: toPgBytea(env.sig),
  });
  // 23505: since 0170 one envelope per SENDER — this device sealed it already.
  if (error && (error as { code?: string }).code !== "23505") throw error;
}

/**
 * Whom to ask the waiting list for: the current version — or, while there is
 * none yet (a first version whose completion did not get through), the newest
 * one this device holds. Without that, a first key left open asked for the
 * current version, got an empty list, and every confirmation failed
 * ("no longer pending") — found live 12.10.2026 (Familie Stark, app before
 * 0147: v1 waited for exactly the confirmations that could not be given).
 */
function waitingVersion(current: number | null, keys: Map<number, unknown>): number | undefined {
  if (current !== null) return undefined;
  return keys.size > 0 ? Math.max(...keys.keys()) : undefined;
}

async function pendingFor(d: RingDeps, scope: KeyScope, scopeId: string, version?: number): Promise<PendingRow[]> {
  const { data, error } = await d.supabase.rpc("e2e_pending_recipients", {
    _scope: scope,
    _scope_id: scopeId,
    ...(version !== undefined ? { _version: version } : {}),
  });
  if (error) throw error;
  return (data ?? []) as PendingRow[];
}

export type ConfirmCase = {
  scope: ContentScope;
  scopeId: string;
  userId: string;
  identityId: string;
  /** changed: known person, new key · new: newcomer with an invitation signed
   *  by someone this device trusts · unsigned: newcomer without one · sender:
   *  unknown person who sent us a key version */
  reason: "changed" | "unsigned" | "new" | "sender";
  fingerprint: string;
  /** reason "new": who invited them (user id). */
  invitedBy?: string;
  /**
   * A newer key version of this scope waits for exactly this yes (S-13): until
   * then the rotation is not complete — whoever left can still read along.
   */
  urgent?: boolean;
};

/**
 * Give every waiting person of the scope all versions I hold — where the rules
 * allow it without a human. Returns who needs a human decision.
 */
export async function releasePending(
  d: RingDeps,
  ready: VaultReady,
  scope: ContentScope,
  scopeId: string,
): Promise<{ released: string[]; confirm: ConfirmCase[] }> {
  const { keys, current, untrustedSenders } = await loadScopeKeys(d, ready, scope, scopeId);
  // A version newer than the current one is a rotation still waiting (S-13).
  const waiting = [...keys.keys()].some((v) => v > (current ?? 0));
  const confirm: ConfirmCase[] = untrustedSenders.map((u) => ({ scope, scopeId, ...u, reason: "sender" as const }));
  const pending = await pendingFor(d, scope, scopeId, waitingVersion(current, keys));
  // P12-1/P13-1: a private answer's holder who lacks ANY version this device holds waits too —
  // a rotation once sealed only the new one to her (without version 1 her device opens nothing,
  // P11-1; without a middle one she cannot read what was written under it). She gets every
  // version below, like any newcomer (duplicates from this sender are refused, 23505).
  if (scope === "answer") {
    const seen = new Set(pending.map((r) => r.identity_id));
    for (const v of [...keys.keys()].sort((a, b) => a - b)) {
      for (const r of await pendingFor(d, scope, scopeId, v)) {
        if (seen.has(r.identity_id)) continue;
        seen.add(r.identity_id);
        pending.push(r);
      }
    }
  }
  if (pending.length === 0 || keys.size === 0) return { released: [], confirm };
  // A private answer (0213, §16): only whom its signed statements name — no
  // vouches adopted, no cards (N-1: a card for it could ride along with a family card).
  if (scope === "answer") {
    const { store, ok } = await answerRecipients(d, ready, scopeId, pending, await loadTrustStore(d.kv, d.userId));
    const released: string[] = [];
    for (const row of pending) {
      const pub = ok.get(row.identity_id);
      if (!pub) continue;
      for (const [version, key] of keys) {
        await insertEnvelope(d, ready, scope, scopeId, version, key, { userId: row.user_id, identityId: row.identity_id, pub });
      }
      released.push(row.user_id);
    }
    await mergeIntoTrustStore(d.kv, d.userId, store);
    return { released, confirm: [] };
  }
  // The version the waiting people lack; a silent release needs proof they held the one before.
  const target = waitingVersion(current, keys) ?? current;
  let store = await adoptVouched(d, ready, await loadTrustStore(d.kv, d.userId), pending.map(candidateOf), {
    scope,
    scopeId,
    version: target,
  });
  // After a rotation, holding an earlier version proves nothing (someone who
  // left held it too): only a vouch for THIS scope by a holder of the current
  // version lets the key go without a card (P1-2, S-05).
  const allowed = await scopeVouchedFor(d, ready, scope, scopeId, target, pending, store);
  const released: string[] = [];
  for (const row of pending) {
    const dec = await decideRelease(row, scope, scopeId, store, selfOf(d, ready), allowed);
    if (dec.kind === "invalid") continue;
    if (dec.kind === "confirm") {
      confirm.push({
        scope,
        scopeId,
        userId: row.user_id,
        identityId: row.identity_id,
        reason: dec.reason,
        fingerprint: dec.fingerprint,
        ...(dec.invitedBy ? { invitedBy: dec.invitedBy } : {}),
        ...(waiting ? { urgent: true } : {}),
      });
      continue;
    }
    store = dec.store;
    for (const [version, key] of keys) {
      await insertEnvelope(d, ready, scope, scopeId, version, key, {
        userId: row.user_id,
        identityId: row.identity_id,
        pub: dec.pub,
      });
    }
    released.push(row.user_id);
  }
  await mergeIntoTrustStore(d.kv, d.userId, store);
  return { released, confirm };
}

/**
 * Seal `version` (whose key I hold) for everyone allowed, and make it current.
 * People still waiting for a human do not hold it up (0147 counts only those
 * already admitted): they get it with the confirmation. Returns who still
 * needs a human decision.
 */
export async function fillVersion(
  d: RingDeps,
  ready: VaultReady,
  scope: ContentScope,
  scopeId: string,
  version: number,
  key: Bytes,
): Promise<ConfirmCase[]> {
  const pending = await pendingFor(d, scope, scopeId, version);
  // A private answer (0213, §16): the new version goes to whom its statements name
  // NOW — holding an earlier one proves nothing (a removed trustee held it, R3-5).
  if (scope === "answer") {
    const { store: next, ok } = await answerRecipients(d, ready, scopeId, pending, await loadTrustStore(d.kv, d.userId));
    // P12-1 (twelfth round): a holder new to this answer also gets every EARLIER version this
    // device holds and she lacks — without version 1 her device takes no key at all (P11-1).
    // P13-2: a version this device holds only to read goes too, as in releasePending — only to
    // whom answerRecipients names (never „everyone“, K-05), and v1 is bound to the origin anyway.
    const earlier: { version: number; key: Bytes; lacking: Set<string> }[] = [];
    if (version > 1 && ok.size > 0) {
      const held = await loadScopeKeys(d, ready, scope, scopeId);
      for (const [v, k] of held.keys) {
        if (v >= version) continue;
        earlier.push({ version: v, key: k, lacking: new Set((await pendingFor(d, scope, scopeId, v)).map((r) => r.identity_id)) });
      }
    }
    for (const row of pending) {
      const pub = ok.get(row.identity_id);
      if (!pub) continue;
      const to = { userId: row.user_id, identityId: row.identity_id, pub };
      for (const e of earlier) if (e.lacking.has(row.identity_id)) await insertEnvelope(d, ready, scope, scopeId, e.version, e.key, to);
      await insertEnvelope(d, ready, scope, scopeId, version, key, to);
    }
    await mergeIntoTrustStore(d.kv, d.userId, next);
    const { error } = await d.supabase.rpc("e2e_complete_key_version", { _scope: scope, _scope_id: scopeId, _version: version });
    if (error && !/still without an envelope/.test(error.message ?? "")) throw error;
    return [];
  }
  // Vouchers must hold the version before this one; so must everyone released to silently (P1-2).
  let store = await adoptVouched(d, ready, await loadTrustStore(d.kv, d.userId), pending.map(candidateOf), {
    scope,
    scopeId,
    version: version - 1,
  });
  // The rotation itself: whoever held the version before keeps the key; a
  // newcomer confirmed for this scope (vouch) too. Everyone else: a card.
  const heldPrior = await holdersOf(d, ready, scope, scopeId, version - 1, pending.map(holderOf), store);
  for (const id of await scopeVouchedFor(d, ready, scope, scopeId, version - 1, pending, store)) heldPrior.add(id);
  const confirm: ConfirmCase[] = [];
  for (const row of pending) {
    const dec = await decideRelease(row, scope, scopeId, store, selfOf(d, ready), heldPrior);
    if (dec.kind === "invalid") continue;
    if (dec.kind === "confirm") {
      confirm.push({
        scope,
        scopeId,
        userId: row.user_id,
        identityId: row.identity_id,
        reason: dec.reason,
        fingerprint: dec.fingerprint,
        ...(dec.invitedBy ? { invitedBy: dec.invitedBy } : {}),
      });
      continue;
    }
    store = dec.store;
    await insertEnvelope(d, ready, scope, scopeId, version, key, { userId: row.user_id, identityId: row.identity_id, pub: dec.pub });
  }
  await mergeIntoTrustStore(d.kv, d.userId, store);
  const { error } = await d.supabase.rpc("e2e_complete_key_version", {
    _scope: scope,
    _scope_id: scopeId,
    _version: version,
  });
  // Someone admitted before whom THIS device does not trust (yet) has no
  // envelope: their card is in `confirm`, and the confirmation completes it —
  // urgently (S-13): until then whoever left can still read along.
  if (error && !/still without an envelope/.test(error.message ?? "")) throw error;
  return error ? confirm.map((c) => ({ ...c, urgent: true })) : confirm;
}

/** First key of a scope, or a new one after someone left (design §7). */
export async function createScopeKeyVersion(
  d: RingDeps,
  ready: VaultReady,
  scope: ContentScope,
  scopeId: string,
): Promise<{ version: number; confirm: ConfirmCase[] }> {
  // P10-1: a private answer's FIRST key is the one its origin committed to — made when the
  // origin was signed, kept in memory only. P11-8: checked BEFORE a version is begun.
  const staged = scope === "answer" ? stagedFirstKey(scopeId) : undefined;
  if (staged) stagedFirstKeys.delete(scopeId);
  const { data, error } = await d.supabase.rpc("e2e_begin_key_version", { _scope: scope, _scope_id: scopeId });
  if (error) throw error;
  const version = data as number;
  let key: Bytes;
  if (scope === "answer" && (staged || version === 1)) {
    // P11-2 (eleventh round): the staged first key is version 1 or nothing — a server that
    // hands out 2 would leave it lying and make the real key one nobody binds. The row goes again.
    if (!staged || version !== 1) throw new Error("createScopeKeyVersion: the answer's first key must be version 1");
    key = staged;
  } else key = generateContentKey();
  await publishKeyCommit(d, ready, scope, scopeId, version, key);
  await insertEnvelope(d, ready, scope, scopeId, version, key, {
    userId: d.userId,
    identityId: ready.identityId,
    pub: { x25519Pub: ready.ak.x25519Pub, edPk: ready.ak.edPk },
  });
  return { version, confirm: await fillVersion(d, ready, scope, scopeId, version, key) };
}

/**
 * The first key of a family that does not exist yet (Schritt 3, G1): this
 * device founds it, so it makes FMK_1 and wraps it for its own account key.
 * e2e_create_family (0159) stores family, version 1 and this envelope in one
 * transaction — the name never reaches the server unsealed.
 */
export async function foundingKey(
  userId: string,
  ready: VaultReady,
  familyId: string,
): Promise<{ rowKeys: RowKeys; envelope: { enc: string; ct: string; sig: string } }> {
  const key = generateContentKey();
  const env = await sealEnvelope({
    scope: "family",
    scopeId: familyId,
    version: 1,
    contentKey: key,
    recipient: userId,
    recipientPub: { x25519Pub: ready.ak.x25519Pub, edPk: ready.ak.edPk },
    sender: userId,
    senderAk: ready.ak,
  });
  return {
    rowKeys: await rowKeysOfRaw(new Map([[1, key]]), 1),
    envelope: { enc: toPgBytea(env.enc), ct: toPgBytea(env.ct), sig: toPgBytea(env.sig) },
  };
}

/**
 * The first key of a scope THIS device just made the row of — a collaborative
 * story, an interview (H1, internal review 01.12.2026). Nobody else's version
 * may be taken: a server that slips in v1 first (its own account, commitment
 * and envelope) would otherwise be opened on first use, and every word written
 * here sealed under its key; an honest member's device the server named keeper
 * would do the same with ITS key. So this device never takes a first use in
 * this scope, and the version it writes under must be its own.
 */
export async function makeOwnFirstKey(d: RingDeps, ready: VaultReady, scope: ContentScope, scopeId: string): Promise<void> {
  // No first use here from now on (loadScopeKeys pass 2): I made this scope.
  await d.kv.set(`held:${d.userId}:${scope}:${scopeId}`, true);
  const foreign = async () => {
    const { data, error } = await d.supabase.from("key_versions").select("version, created_by").eq("scope", scope).eq("scope_id", scopeId);
    if (error) throw error;
    return ((data ?? []) as { version: number; created_by: string | null }[]).some((v) => v.created_by !== d.userId);
  };
  if (await foreign()) throw new Error("makeOwnFirstKey: a version I did not make");
  await ensureScopeKey(d, ready, scope, scopeId);
  // The version to write under is mine — and one this device holds.
  const { data: st, error } = await d.supabase.from("key_scope_state").select("current_version").eq("scope", scope).eq("scope_id", scopeId).maybeSingle();
  if (error) throw error;
  const current = (st as { current_version: number | null } | null)?.current_version ?? null;
  if (await foreign()) throw new Error("makeOwnFirstKey: a version I did not make");
  const { keys } = await loadScopeKeys(d, ready, scope, scopeId);
  if (current === null || !keys.has(current)) throw new Error("makeOwnFirstKey: no own current key");
}

/**
 * Make sure the scope HAS a current key that nobody who left knows — the
 * owner's device creates the first family key of a pilot family when it opens
 * (Etappe 2, 0133), and the next one after someone left (Etappe 4, design §7).
 *   no version yet            → create the first one;
 *   current, nothing due      → nothing to do;
 *   a version newer than the current one that I hold and that was begun after
 *   the last departure (0143: same epoch)
 *                             → an earlier run stopped half way (tab closed, or
 *                               waiting for a confirmation): seal it for whoever
 *                               is still missing;
 *   rotation due              → a new version — but only from a device that
 *                               holds the current one: a device in the middle of
 *                               a rescue would hand out a key from an account
 *                               key the others do not trust yet;
 *   none current, none held   → nothing (a release for a device that has it).
 * Callers serialise per scope (Web Lock), because e2e_begin_key_version always
 * hands out the NEXT number. Two owners on two devices may both rotate: they get
 * v+1 and v+2, the higher one becomes current.
 */
export async function ensureScopeKey(
  d: RingDeps,
  ready: VaultReady,
  scope: ContentScope,
  scopeId: string,
): Promise<ConfirmCase[]> {
  const [{ data: versions, error: e1 }, { data: st, error: e2 }] = await Promise.all([
    d.supabase.from("key_versions").select("version, epoch").eq("scope", scope).eq("scope_id", scopeId),
    d.supabase
      .from("key_scope_state")
      .select("current_version, rotation_pending, rotation_epoch")
      .eq("scope", scope)
      .eq("scope_id", scopeId)
      .maybeSingle(),
  ]);
  if (e1 || e2) throw e1 ?? e2;
  // H3 (review round 4): a private answer's versions only from a holder its origin
  // names — never because the server lists this device as its keeper.
  if (scope === "answer") {
    const facts = await answerFacts(d, ready, scopeId).catch(() => null);
    if (!facts || facts.readOnly || (!facts.releaseVerified && !facts.named.has(ready.identityId))) return [];
  }
  const all = (versions ?? []) as { version: number; epoch: number }[];
  // P11-8: a private answer's first version only from the device holding its staged first key.
  if (all.length === 0 && scope === "answer" && !stagedFirstKey(scopeId)) return [];
  if (all.length === 0) return (await createScopeKeyVersion(d, ready, scope, scopeId)).confirm;
  const state = st as { current_version: number | null; rotation_pending: boolean; rotation_epoch: number } | null;
  const current = state?.current_version ?? null;
  const due = state?.rotation_pending === true;
  if (current !== null && !due) return [];

  const { keys, readOnly } = await loadScopeKeys(d, ready, scope, scopeId);
  // A version this device may only read is never handed on to everyone (K-05).
  const unfinished = all
    .filter((v) => keys.has(v.version) && !readOnly.has(v.version) && (current === null || v.version > current))
    .filter((v) => !due || v.epoch === state!.rotation_epoch)
    .map((v) => v.version);
  if (unfinished.length > 0) {
    const newest = Math.max(...unfinished);
    return fillVersion(d, ready, scope, scopeId, newest, keys.get(newest)!);
  }
  if (due && (current === null ? keys.size > 0 : keys.has(current))) {
    return (await createScopeKeyVersion(d, ready, scope, scopeId)).confirm;
  }
  return [];
}

export type RowKeys = {
  /** Every version this device can open, as non-extractable AES-256-GCM keys (row format v1). */
  keys: Map<number, CryptoKey>;
  /** The HKDF row key of each version (format v2, AP-Zeilen v2), non-extractable. */
  v2Keys: Map<number, CryptoKey>;
  /** The HKDF media-seal key of each version (cover/logo in format v2, mediaSeal.ts). */
  sealKeys: Map<number, CryptoKey>;
  /** The tag blind-index key of each version (design §4.5), non-extractable. */
  tagKeys: Map<number, CryptoKey>;
  /** The media base key of each version (E5.1, objectKey.ts) — derives only. */
  mediaBases: Map<number, CryptoKey>;
  /** The version new rows are written with (null: no complete key yet). */
  current: number | null;
  /** Versions this device may only read (opened through an earlier key, K-05). */
  readOnly?: ReadonlySet<number>;
  /** Scope `answer`: the recorder its origin proves (P8-4) — for rows whose author column a deletion emptied. */
  answerRecorder?: string;
};

/**
 * The scope's keys for encrypted rows (Etappe 2, design §4.3): reading needs
 * every version a row may carry, writing the current one. Same trust rules as
 * loadScopeKeys — this only turns the raw bytes into keys that cannot be read
 * back out of WebCrypto.
 */
export async function loadRowKeys(
  d: RingDeps,
  ready: VaultReady,
  scope: ContentScope,
  scopeId: string,
): Promise<RowKeys> {
  const { keys, current, readOnly, answerRecorder } = await loadScopeKeys(d, ready, scope, scopeId);
  const out = await rowKeysOfRaw(keys, current, readOnly);
  return answerRecorder ? { ...out, answerRecorder } : out;
}

/**
 * Everything rows and media need from a scope's raw keys — also for a key this
 * device made a moment ago and the server has not seen yet (founding a family,
 * Schritt 3).
 */
export async function rowKeysOfRaw(
  keys: ReadonlyMap<number, Bytes>,
  current: number | null,
  readOnly: ReadonlySet<number> = new Set(),
): Promise<RowKeys> {
  const out = new Map<number, CryptoKey>();
  const tagKeys = new Map<number, CryptoKey>();
  const mediaBases = new Map<number, CryptoKey>();
  const v2Keys = new Map<number, CryptoKey>();
  const sealKeys = new Map<number, CryptoKey>();
  for (const [v, raw] of keys) {
    out.set(v, await importAesKey(raw));
    v2Keys.set(v, await rowKeyV2(raw));
    sealKeys.set(v, await mediaSealKeyV2(raw));
    // Derived while the raw bytes are at hand — the AES key cannot give them back.
    tagKeys.set(v, await tagIndexKey(raw));
    mediaBases.set(v, await mediaBaseKey(raw));
  }
  return {
    keys: out,
    v2Keys,
    sealKeys,
    tagKeys,
    mediaBases,
    current: current !== null && out.has(current) && !readOnly.has(current) ? current : null,
    readOnly,
  };
}

/**
 * A human confirmed this person's key (design §6.2) — after a call, in person,
 * or by comparing the safety code. Adopts exactly the fingerprint that was on
 * screen, then releases.
 */
export async function confirmPerson(d: RingDeps, ready: VaultReady, c: ConfirmCase): Promise<void> {
  if (c.reason === "sender") return confirmSender(d, ready, c);
  // N-1: a private answer's key never goes on a human's yes — only on its signed statements.
  if (c.scope === "answer") throw new Error("confirmPerson: no cards for private answers");
  const held = await loadScopeKeys(d, ready, c.scope, c.scopeId);
  let pending = (await pendingFor(d, c.scope, c.scopeId, waitingVersion(held.current, held.keys))).find(
    (r) => r.user_id === c.userId,
  );
  // Or the rotation this device holds ahead of the current version (fillVersion's
  // urgent card): someone who holds the current version but whom this device
  // does not trust yet — after its own start over, everyone (§28, 04.12.2026).
  const ahead = held.current === null ? [] : [...held.keys.keys()].filter((v) => v > held.current!);
  if (!pending && ahead.length > 0) {
    pending = (await pendingFor(d, c.scope, c.scopeId, Math.max(...ahead))).find((r) => r.user_id === c.userId);
  }
  if (!pending || pending.identity_id !== c.identityId) throw new Error("confirmPerson: no longer pending");
  const pub = pubOf(pending);
  if ((await fingerprint(pub)) !== c.fingerprint) throw new Error("confirmPerson: key changed meanwhile");
  let store = await loadTrustStore(d.kv, d.userId);
  if (store.entries[c.userId]?.pendingChange?.fingerprint === c.fingerprint) {
    store = acceptChange(store, c.userId, c.fingerprint);
  } else {
    const seen = await observe(store, {
      userId: c.userId,
      identityId: c.identityId,
      pub,
      selfSig: fromPgBytea(pending.self_sig),
    });
    if (seen.status === "changed") store = acceptChange(seen.store, c.userId, c.fingerprint);
    else if (seen.status === "invalid") throw new Error("confirmPerson: invalid self-signature");
    else store = withOrigin(seen.store, c.userId, "confirmed");
  }
  await mergeIntoTrustStore(d.kv, d.userId, store);
  await publishVouch(d, ready, c.userId, c.identityId, c.fingerprint, {
    scope: c.scope,
    scopeId: c.scopeId,
    version: waitingVersion(held.current, held.keys) ?? held.current,
  });
  // H4 (review round 4): a card on a valid signed GUEST invitation (in the scope
  // `interview` the only invitation is the guest's, 0211) makes this person the
  // guest this device knows — the one a private answer recorded here may name.
  // N-1 (fifth round): a card never replaces a guest already known here — then the safety code decides.
  if (c.scope === "interview" && c.reason === "new" && c.invitedBy && !(await knownGuestOf(d, c.scopeId))) {
    await rememberInterviewGuest(d, c.scopeId, { userId: c.userId, identityId: c.identityId, fingerprint: c.fingerprint });
  }
    // A human said yes HERE, for this scope: release now, even without proof of
  // an earlier version (that proof is only what a SILENT release needs).
  await releaseConfirmed(d, ready, c.scope, c.scopeId, pending, pub);
  await releasePending(d, ready, c.scope, c.scopeId);
  // A rotation that was waiting for exactly this person can finish now.
  const { keys, current } = await loadScopeKeys(d, ready, c.scope, c.scopeId);
  for (const v of [...keys.keys()].filter((v) => v > (current ?? 0)).sort((a, b) => a - b)) {
    await d.supabase.rpc("e2e_complete_key_version", { _scope: c.scope, _scope_id: c.scopeId, _version: v });
  }
}

/** Trust an unknown sender after a human confirmed them (no release involved). */
async function confirmSender(d: RingDeps, ready: VaultReady, c: ConfirmCase): Promise<void> {
  const { data, error } = await d.supabase
    .from("user_identity_keys")
    .select("id, user_id, x25519_pub, ed25519_pub, self_sig")
    .eq("id", c.identityId)
    .maybeSingle();
  if (error) throw error;
  const row = data as IdentityRow | null;
  if (!row || row.user_id !== c.userId || (await fingerprint(pubOf(row))) !== c.fingerprint) {
    throw new Error("confirmPerson: sender key changed meanwhile");
  }
  const store = await loadTrustStore(d.kv, d.userId);
  const seen = await observe(store, { userId: c.userId, identityId: row.id, pub: pubOf(row), selfSig: fromPgBytea(row.self_sig) });
  if (seen.status === "invalid") throw new Error("confirmPerson: invalid self-signature");
  await mergeIntoTrustStore(
    d.kv,
    d.userId,
    seen.status === "changed" ? acceptChange(seen.store, c.userId, c.fingerprint) : withOrigin(seen.store, c.userId, "confirmed"),
  );
  await publishVouch(d, ready, c.userId, c.identityId, c.fingerprint);
}

/** Seal every version this device holds for one person a human just confirmed for this scope. */
async function releaseConfirmed(
  d: RingDeps,
  ready: VaultReady,
  scope: ContentScope,
  scopeId: string,
  row: PendingRow,
  pub: PublicAccountKey,
): Promise<void> {
  const { keys } = await loadScopeKeys(d, ready, scope, scopeId);
  for (const [version, key] of keys) {
    await insertEnvelope(d, ready, scope, scopeId, version, key, { userId: row.user_id, identityId: row.identity_id, pub });
  }
}

// --- Vouches (0148, design §5.4) ---------------------------------------------------

type Candidate = { userId: string; identityId: string; pub: PublicAccountKey; selfSig: Uint8Array };

const candidateOf = (row: PendingRow): Candidate => ({
  userId: row.user_id,
  identityId: row.identity_id,
  pub: pubOf(row),
  selfSig: fromPgBytea(row.self_sig),
});

/**
 * A human here confirmed this key: say so, signed, for the rest of the family
 * (0148). Best effort — the confirmation on this device stands either way, and
 * the database refuses it from people who may not release (Q19).
 */
async function publishVouch(
  d: RingDeps,
  ready: VaultReady,
  subject: string,
  subjectIdentity: string,
  fp: string,
  scope?: { scope: ContentScope; scopeId: string; version: number | null },
) {
  if (subject === d.userId) return;
  const sig = signVouch(ready.ak, { subject, subjectIdentity, fingerprint: fp });
  await d.supabase
    .from("key_vouches")
    .insert({ voucher: d.userId, voucher_identity: ready.identityId, subject, subject_identity: subjectIdentity, sig: toPgBytea(sig) })
    .then(
      () => undefined,
      () => undefined,
    );
  // A private answer (0213) takes no scope vouches: its holders are named by signed statements.
  if (!scope || scope.version === null || scope.scope === "answer") return;
  // The yes was for THIS scope and version: other holders may then release
  // exactly that version silently (0164).
  const scoped = signScopeVouch(ready.ak, {
    scope: scope.scope,
    scopeId: scope.scopeId,
    version: scope.version,
    subject,
    subjectIdentity,
    fingerprint: fp,
  });
  await d.supabase
    .from("key_scope_vouches")
    .insert({
      scope: scope.scope,
      scope_id: scope.scopeId,
      version: scope.version,
      voucher: d.userId,
      voucher_identity: ready.identityId,
      subject,
      subject_identity: subjectIdentity,
      sig: toPgBytea(scoped),
    })
    .then(
      () => undefined,
      () => undefined,
    );
}

/**
 * Keys new to this device (or a person's NEW key) that someone this device
 * trusts has vouched for are adopted — the one human yes counts for everyone.
 * A vouch only counts from a voucher whose CURRENT key this device holds (or
 * this person's own other device), never from the person themselves, and only
 * for exactly the identity and fingerprint presented. And (S-05, 17.10.2026)
 * only from someone who provably holds `ctx.version` of THIS scope — somebody
 * who left, or was only ever met on first use, vouches for nothing. Without
 * `ctx` only my own devices count. Returns the store as it is then (unchanged
 * when nothing applied); the caller saves it.
 */
export async function adoptVouched(
  d: RingDeps,
  ready: VaultReady,
  store: TrustStore,
  candidates: Candidate[],
  ctx?: { scope: KeyScope; scopeId: string; version: number | null },
): Promise<TrustStore> {
  const others = candidates.filter((c) => c.userId !== d.userId);
  if (others.length === 0) return store;
  const { data, error } = await d.supabase
    .from("key_vouches")
    .select("voucher, subject, subject_identity, sig")
    .in("subject_identity", [...new Set(others.map((c) => c.identityId))]);
  if (error || !data || data.length === 0) return store;
  const rows = data as { voucher: string; subject: string; subject_identity: string; sig: string }[];
  const me = { x25519Pub: ready.ak.x25519Pub, edPk: ready.ak.edPk };

  // Vouchers other than me must hold the scope's current version (and be more than a first use).
  const vouchers: Holder[] = [];
  for (const id of new Set(rows.map((r) => r.voucher))) {
    if (id === d.userId || !earnsSilentTrust(store, id)) continue;
    const e = store.entries[id];
    vouchers.push({ userId: id, identityId: e.identityId, x25519Pub: fromB64url(e.x25519Pub) });
  }
  const holding = ctx ? await holdersOf(d, ready, ctx.scope, ctx.scopeId, ctx.version, vouchers, store) : new Set<string>();
  const mayVouch = (id: string) => id === d.userId || vouchers.some((v) => v.userId === id && holding.has(v.identityId));

  let next = store;
  for (const c of others) {
    // A key this person moved away from stays behind, whoever vouched for it
    // back then — me included (KP-05: the server may hand it out as pending).
    if (next.entries[c.userId]?.previous.includes(await fingerprint(c.pub))) continue;
    const seen = await observe(
      next,
      { userId: c.userId, identityId: c.identityId, pub: c.pub, selfSig: c.selfSig },
      new Date(),
      "vouched",
    );
    // Known only as a first use from another scope (P11-7): a vouch here adds
    // this scope — and leaves it a first use (S-18).
    const elsewhere =
      seen.status === "known" && !!ctx && ctx.scope !== "avatar" && !trustedIn(next.entries[c.userId], tofuScopeOf(ctx.scope, ctx.scopeId));
    if (seen.status !== "new" && seen.status !== "changed" && !elsewhere) continue;
    const fp = await fingerprint(c.pub);
    const vouched = rows.some((r) => {
      if (r.subject !== c.userId || r.subject_identity !== c.identityId || r.voucher === c.userId) return false;
      if (!mayVouch(r.voucher)) return false;
      const voucher = r.voucher === d.userId ? me : trustedKey(next, r.voucher);
      return !!voucher && verifyVouch(voucher, { subject: c.userId, subjectIdentity: c.identityId, fingerprint: fp }, fromPgBytea(r.sig));
    });
    if (!vouched) continue;
    if (elsewhere) next = withTofuScope(seen.store, c.userId, tofuScopeOf(ctx!.scope, ctx!.scopeId));
    else next = seen.status === "changed" ? acceptChange(seen.store, c.userId, fp, "vouched") : seen.store;
  }
  return next;
}

/**
 * Scopes this person may hold keys for (RLS returns only those) — also one
 * whose first version is not current yet: its waiting people must still get
 * their card (live 12.10.2026). A scope this device holds nothing of returns
 * at once in releasePending.
 */
export async function myScopes(d: RingDeps): Promise<{ scope: ContentScope; scopeId: string }[]> {
  const { data, error } = await d.supabase.from("key_scope_state").select("scope, scope_id").in("scope", ["family", "story", "interview", "answer"]);
  if (error) throw error;
  return ((data ?? []) as { scope: ContentScope; scope_id: string }[]).map((r) => ({ scope: r.scope, scopeId: r.scope_id }));
}

/** Run on every unlocked page load: release what may be released, collect the rest. */
export async function processPendingReleases(d: RingDeps, ready: VaultReady): Promise<ConfirmCase[]> {
  const out: ConfirmCase[] = [];
  for (const s of await myScopes(d)) {
    try {
      out.push(...(await releasePending(d, ready, s.scope, s.scopeId)).confirm);
    } catch {
      // One scope failing (e.g. just left the family) must not stop the others.
    }
  }
  // My profile picture's key to people who became known since (E3.6). Silent:
  // it never asks a human (see releaseOwnAvatar).
  await releaseOwnAvatar(d, ready).catch(() => {});
  return out;
}

// --- Profile pictures (E2E Etappe 3 · E3.6, design §3) ------------------------------
//
// One key per person (scope "avatar", scope id = the person), made by their
// own device and sealed by it for everyone allowed to see the picture
// (e2e_may_hold: shares a family or a collaborative story). Stricter than the
// family and story keys, on purpose:
//   • only the person's own envelopes count (loadScopeKeys filters by sender);
//   • no trust on first use and no confirmation cards — the key goes to people
//     this device already trusts, the rest see initials until a family or
//     story key has made them known (then the next release picks them up).
// A version is therefore rarely "complete"; the newest held version is used.

/** The newest avatar key version of `ownerId` this device can open, or null. */
export async function avatarKey(
  d: RingDeps,
  ready: VaultReady,
  ownerId: string,
): Promise<{ version: number; key: Bytes; all: Map<number, Bytes> } | null> {
  const { keys } = await loadScopeKeys(d, ready, "avatar", ownerId);
  if (keys.size === 0) return null;
  const version = Math.max(...keys.keys());
  return { version, key: keys.get(version)!, all: keys };
}

/** My own avatar key — the first one is made here (needs a pilot family, 0133). */
export async function ensureOwnAvatarKey(d: RingDeps, ready: VaultReady): Promise<{ version: number; key: Bytes }> {
  const have = await avatarKey(d, ready, d.userId);
  if (have) return { version: have.version, key: have.key };
  return newOwnAvatarVersion(d, ready);
}

/**
 * Etappe 4 (0143): someone I shared a family or story with left, or my account
 * key was replaced — my next picture gets a key they never held. The picture
 * that is up stays under its version (they saw it already, Q14); begin clears
 * the marking for avatars. Only when I had a key before: no picture, nothing to
 * rotate. Callers hold the same Web Lock as uploadE2eAvatar.
 */
export async function rotateOwnAvatarIfDue(d: RingDeps, ready: VaultReady): Promise<boolean> {
  const { data, error } = await d.supabase
    .from("key_scope_state")
    .select("rotation_pending")
    .eq("scope", "avatar")
    .eq("scope_id", d.userId)
    .maybeSingle();
  if (error) throw error;
  if (!(data as { rotation_pending: boolean } | null)?.rotation_pending) return false;
  if (!(await avatarKey(d, ready, d.userId))) return false;
  await newOwnAvatarVersion(d, ready);
  return true;
}

async function newOwnAvatarVersion(d: RingDeps, ready: VaultReady): Promise<{ version: number; key: Bytes }> {
  const { data, error } = await d.supabase.rpc("e2e_begin_key_version", { _scope: "avatar", _scope_id: d.userId });
  if (error) throw error;
  const version = data as number;
  const key = generateContentKey();
  await publishKeyCommit(d, ready, "avatar", d.userId, version, key);
  await insertEnvelope(d, ready, "avatar", d.userId, version, key, {
    userId: d.userId,
    identityId: ready.identityId,
    pub: { x25519Pub: ready.ak.x25519Pub, edPk: ready.ak.edPk },
  });
  return { version, key };
}

/** Seal my newest avatar key for everyone allowed whom this device already trusts. */
export async function releaseOwnAvatar(d: RingDeps, ready: VaultReady): Promise<string[]> {
  const mine = await avatarKey(d, ready, d.userId);
  if (!mine) return [];
  const store = await loadTrustStore(d.kv, d.userId);
  const released: string[] = [];
  for (const row of await pendingFor(d, "avatar", d.userId, mine.version)) {
    const pub = pubOf(row);
    const seen = await observe(store, {
      userId: row.user_id,
      identityId: row.identity_id,
      pub,
      selfSig: fromPgBytea(row.self_sig),
    });
    if (seen.status !== "known") continue;
    await insertEnvelope(d, ready, "avatar", d.userId, mine.version, mine.key, {
      userId: row.user_id,
      identityId: row.identity_id,
      pub,
    });
    released.push(row.user_id);
  }
  return released;
}

// --- Safety codes (design §5.5) ------------------------------------------------------

/** The 60-digit code between me and `userId`'s key `identityId`, and its fingerprint. */
export async function safetyCodeWith(
  d: RingDeps,
  ready: VaultReady,
  userId: string,
  identityId: string,
): Promise<{ code: string; fingerprint: string; ownFirst: boolean }> {
  const { data, error } = await d.supabase
    .from("user_identity_keys")
    .select("id, user_id, x25519_pub, ed25519_pub, self_sig")
    .eq("id", identityId)
    .maybeSingle();
  if (error) throw error;
  const row = data as IdentityRow | null;
  if (!row || row.user_id !== userId) throw new Error("safetyCodeWith: unknown identity");
  const pub = pubOf(row);
  const groups = await safetyCode({ userId: d.userId, edPk: ready.ak.edPk }, { userId, edPk: pub.edPk });
  const code = groups.join("");
  // The halves are sorted; which one is mine labels them (KP-06).
  const ownFirst = code.startsWith(await safetyCodeHalf(d.userId, ready.ak.edPk));
  return { code, fingerprint: await fingerprint(pub), ownFirst };
}

/**
 * A human compared the safety code with `userId` over exactly this key (§16.4,
 * R3-4): take it in as confirmed — also when this device did not know the
 * person yet (a guest's device knows the family only from first use, if at
 * all), and also when it replaces a key this device knew (the compared code is
 * the human yes a changed key needs). Refuses a key whose fingerprint is not
 * the one shown.
 */
export async function confirmByCode(
  d: RingDeps,
  userId: string,
  identityId: string,
  fingerprintShown: string,
  /** Compared as the GUEST of this interview (H4): remembered as such. */
  guestOf?: string,
): Promise<void> {
  const k = await keyById(d, userId, identityId);
  if (!k || k.fingerprint !== fingerprintShown) throw new Error("confirmByCode: not the key that was shown");
  const { data } = await d.supabase.from("user_identity_keys").select("self_sig").eq("id", identityId).maybeSingle();
  const selfSig = (data as { self_sig?: string } | null)?.self_sig;
  if (!selfSig) throw new Error("confirmByCode: no self-signature");
  const store = await loadTrustStore(d.kv, d.userId);
  const seen = await observe(store, { userId, identityId, pub: k.pub, selfSig: fromPgBytea(selfSig) }, new Date(), "confirmed");
  if (seen.status === "invalid") throw new Error("confirmByCode: invalid self-signature");
  const next = seen.status === "changed" ? acceptChange(seen.store, userId, fingerprintShown) : withOrigin(seen.store, userId, "confirmed");
  await mergeIntoTrustStore(d.kv, d.userId, markVerified(next, userId, fingerprintShown));
  if (guestOf) await rememberInterviewGuest(d, guestOf, { userId, identityId, fingerprint: fingerprintShown });
}

/** After comparing the code: remember that this person's CURRENT key was checked. */
export async function markPersonVerified(d: RingDeps, userId: string, fingerprintShown: string): Promise<void> {
  const store = await loadTrustStore(d.kv, d.userId);
  await mergeIntoTrustStore(d.kv, d.userId, markVerified(store, userId, fingerprintShown));
}

/**
 * The people of my families as the server lists them (KP-01, KP-08): the
 * families we share and the account key the server names for them now — only
 * with a valid self-signature, and for COMPARING only: nothing here is trusted.
 * A newcomer can so compare codes before the first envelope arrives.
 */
export async function familyPeople(
  d: RingDeps,
): Promise<Map<string, { familyIds: string[]; key: { identityId: string; fingerprint: string } | null }>> {
  const out = new Map<string, { familyIds: string[]; key: { identityId: string; fingerprint: string } | null }>();
  const { data: mine, error: e1 } = await d.supabase.from("family_members").select("family_id").eq("user_id", d.userId);
  if (e1) throw e1;
  const families = ((mine ?? []) as { family_id: string }[]).map((r) => r.family_id);
  if (families.length === 0) return out;
  const { data: members, error: e2 } = await d.supabase
    .from("family_members")
    .select("family_id, user_id")
    .in("family_id", families);
  if (e2) throw e2;
  for (const m of (members ?? []) as { family_id: string; user_id: string }[]) {
    if (m.user_id === d.userId) continue;
    const p = out.get(m.user_id) ?? { familyIds: [], key: null };
    if (!p.familyIds.includes(m.family_id)) p.familyIds.push(m.family_id);
    out.set(m.user_id, p);
  }
  if (out.size === 0) return out;
  const { data: keys, error: e3 } = await d.supabase
    .from("user_identity_keys")
    .select("id, user_id, x25519_pub, ed25519_pub, self_sig")
    .in("user_id", [...out.keys()])
    .is("replaced_at", null);
  if (e3) throw e3;
  for (const row of (keys ?? []) as IdentityRow[]) {
    const p = out.get(row.user_id);
    const pub = pubOf(row);
    if (!p || !verifySelf(pub, row.user_id, fromPgBytea(row.self_sig))) continue;
    p.key = { identityId: row.id, fingerprint: await fingerprint(pub) };
  }
  return out;
}

/** People this device trusts, for the safety code list. */
export async function trustedPeople(
  d: RingDeps,
): Promise<{ userId: string; identityId: string; fingerprint: string; verified: boolean; firstSeen: string }[]> {
  const store = await loadTrustStore(d.kv, d.userId);
  return Object.entries(store.entries).map(([userId, e]) => ({
    userId,
    identityId: e.identityId,
    fingerprint: e.fingerprint,
    verified: e.verified,
    // When my devices first saw this person (KP-08: tells two of the same name apart).
    firstSeen: e.firstSeen,
  }));
}
