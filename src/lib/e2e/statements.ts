// =============================================================================
// Signed statements and the tag blind index.
//
// Invitation (docs/e2e-design.md §5.3): the INVITER's device signs who was
// invited to what. Since 12.10.2026 this only names the inviter on the
// confirmation card — a human says yes to every newcomer (Q14).
//
// Vouch (§5.4, 0148): a person who confirmed someone's account key says so,
// signed, so that the rest of the family need not ask again: "this key (user,
// identity, fingerprint) belongs to this person". Another device takes it only
// from someone IT trusts.
//
// Pairing transfer (§5.2): the old device seals the account key (and its trust
// store) under a key from the pairing's Diffie-Hellman secret — the one the
// compared code comes from — bound to user, nonce and both ephemeral keys.
//
// Tag index (§4.5): tags stay unique per family without a plaintext name.
// =============================================================================

import { x25519 } from "@noble/curves/ed25519.js";

import {
  aesOpen,
  aesSeal,
  E2eError,
  encodeFields,
  fromB64url,
  fromUtf8,
  hkdf,
  importAesKey,
  randomBytes,
  sha256,
  toB64url,
  utf8,
  type Bytes,
} from "./bytes";
import {
  deserializeAccountKey,
  serializeAccountKey,
  sign,
  verify,
  type AccountKey,
  type PublicAccountKey,
} from "./identity";

// --- Invitations ------------------------------------------------------------

export type InvitationStatement = {
  scope: "family" | "story" | "interview";
  scopeId: string;
  invitationId: string;
  email: string;
  role: string;
  expiresAt: string; // ISO-8601, as stored
};

const CTX_INVITE = "fm/invite/v1";

export function normalizeEmail(email: string): string {
  return email.trim().toLowerCase();
}

function inviteFields(s: InvitationStatement) {
  return [s.scope, s.scopeId, s.invitationId, normalizeEmail(s.email), s.role, s.expiresAt] as const;
}

export function signInvitation(inviterAk: AccountKey, s: InvitationStatement): Bytes {
  return sign(inviterAk.edSk, CTX_INVITE, ...inviteFields(s));
}

export function verifyInvitation(
  inviterPub: PublicAccountKey,
  s: InvitationStatement,
  sig: Uint8Array,
): boolean {
  return verify(inviterPub.edPk, sig, CTX_INVITE, ...inviteFields(s));
}

// --- Vouches ---------------------------------------------------------------------

export type VouchStatement = { subject: string; subjectIdentity: string; fingerprint: string };

const CTX_VOUCH = "fm/vouch/v1";

export function signVouch(voucherAk: AccountKey, v: VouchStatement): Bytes {
  return sign(voucherAk.edSk, CTX_VOUCH, v.subject, v.subjectIdentity, v.fingerprint);
}

export function verifyVouch(voucherPub: PublicAccountKey, v: VouchStatement, sig: Uint8Array): boolean {
  return verify(voucherPub.edPk, sig, CTX_VOUCH, v.subject, v.subjectIdentity, v.fingerprint);
}

/**
 * A vouch for ONE scope and version (0164, P1-2): "a human here confirmed
 * this key for this family / story while version v was current". Only such a
 * vouch lets another device release exactly that version without asking
 * again — after a rotation it counts for nothing (someone who left).
 */
export type ScopeVouchStatement = VouchStatement & { scope: "family" | "story" | "interview"; scopeId: string; version: number };
const CTX_SCOPE_VOUCH = "fm/vouch/v2";

export function signScopeVouch(voucherAk: AccountKey, v: ScopeVouchStatement): Bytes {
  return sign(voucherAk.edSk, CTX_SCOPE_VOUCH, v.scope, v.scopeId, v.version, v.subject, v.subjectIdentity, v.fingerprint);
}

export function verifyScopeVouch(voucherPub: PublicAccountKey, v: ScopeVouchStatement, sig: Uint8Array): boolean {
  return verify(voucherPub.edPk, sig, CTX_SCOPE_VOUCH, v.scope, v.scopeId, v.version, v.subject, v.subjectIdentity, v.fingerprint);
}

/**
 * A version's key commitment (0170, S-07, P3-5): the device that made version
 * v of a scope says which key it is — `commit` is fm/key-commit/v1 over the
 * key (keyRing.ts). A recipient takes only a key that matches, whoever sealed
 * the envelope: a member slipping in another key for a newcomer gets nowhere.
 */
export type KeyCommitStatement = { scope: "family" | "story" | "avatar" | "interview" | "answer"; scopeId: string; version: number; commit: Uint8Array };
const CTX_KEY_COMMIT = "fm/key-commit-sig/v1";

export function signKeyCommit(creatorAk: AccountKey, c: KeyCommitStatement): Bytes {
  return sign(creatorAk.edSk, CTX_KEY_COMMIT, c.scope, c.scopeId, c.version, c.commit);
}

export function verifyKeyCommit(creatorPub: PublicAccountKey, c: KeyCommitStatement, sig: Uint8Array): boolean {
  return verify(creatorPub.edPk, sig, CTX_KEY_COMMIT, c.scope, c.scopeId, c.version, c.commit);
}

/**
 * Withdrawing a waiting account key from one of my devices (S-08): signed with
 * my CURRENT account key over the waiting key — a stolen session alone cannot
 * cancel my rescue any more. The mail link stays the other way.
 */
const CTX_START_OVER_CANCEL = "fm/start-over-cancel/v1";

export function signStartOverCancel(currentAk: AccountKey, userId: string, pendingEdPk: Uint8Array): Bytes {
  return sign(currentAk.edSk, CTX_START_OVER_CANCEL, userId, pendingEdPk);
}

export function verifyStartOverCancel(currentEdPk: Uint8Array, userId: string, pendingEdPk: Uint8Array, sig: Uint8Array): boolean {
  return verify(currentEdPk, sig, CTX_START_OVER_CANCEL, userId, pendingEdPk);
}

/**
 * A backup of my account key (S-11, 0171): my device signs that THIS row —
 * kind, passkey, identity and the exact wrapped key — is mine. A row someone
 * put in with only my session (junk that would silence the recovery-code
 * reminder) carries no valid signature and counts for nothing. `wrappedHash`
 * is SHA-256 of `wrapped_ak`.
 */
export type BackupStatement = { userId: string; kind: "recovery" | "passkey"; credentialId: string; identityId: string; wrappedHash: Uint8Array };
const CTX_BACKUP = "fm/backup/v1";

export function signBackup(ak: AccountKey, b: BackupStatement): Bytes {
  return sign(ak.edSk, CTX_BACKUP, b.userId, b.kind, b.credentialId, b.identityId, b.wrappedHash);
}

export function verifyBackup(edPk: Uint8Array, b: BackupStatement, sig: Uint8Array): boolean {
  return verify(edPk, sig, CTX_BACKUP, b.userId, b.kind, b.credentialId, b.identityId, b.wrappedHash);
}

// --- Pairing transfer (K-02, 18.10.2026) -------------------------------------------
//
// The account key travels sealed under a key from the SAME Diffie-Hellman
// secret both six-digit codes come from (trustCodes.pairingCode): only who
// holds the private key behind the code a human compared can send a transfer
// the new device accepts. Before, it was HPKE to the new device's PUBLIC key —
// the service could have built one itself. With it travels the old device's
// trust store, so the new device starts with whom my devices trust (S-02).
// `enc` (32 bytes, the column's size) is a fresh salt.

function pairTransferInfo(userId: string, nonce: Uint8Array, newDevicePub: Uint8Array, oldDevicePub: Uint8Array) {
  return encodeFields("fm/pair-transfer/v1", userId, nonce, newDevicePub, oldDevicePub);
}

async function pairTransferKey(
  myPriv: Uint8Array,
  theirPub: Uint8Array,
  salt: Uint8Array,
  info: Uint8Array,
): Promise<CryptoKey> {
  const shared = x25519.getSharedSecret(myPriv, theirPub);
  return importAesKey(await hkdf(shared, salt, info, 32));
}

export type PairTransfer = { ak: AccountKey; trust: string | null };

export async function sealPairingTransfer(args: {
  ak: AccountKey;
  /** The old device's trust store as JSON (trustStore.ts), or null. */
  trust: string | null;
  userId: string;
  nonce: Uint8Array;
  oldDevicePriv: Uint8Array;
  newDevicePub: Uint8Array;
  oldDevicePub: Uint8Array;
}): Promise<{ enc: Bytes; ct: Bytes }> {
  const salt = randomBytes(32);
  const info = pairTransferInfo(args.userId, args.nonce, args.newDevicePub, args.oldDevicePub);
  const key = await pairTransferKey(args.oldDevicePriv, args.newDevicePub, salt, info);
  const payload = utf8(JSON.stringify({ ak: toB64url(serializeAccountKey(args.ak)), trust: args.trust }));
  return { enc: salt, ct: await aesSeal(key, payload, info) };
}

export async function openPairingTransfer(args: {
  newDevicePriv: Uint8Array;
  userId: string;
  nonce: Uint8Array;
  newDevicePub: Uint8Array;
  oldDevicePub: Uint8Array;
  enc: Uint8Array;
  ct: Uint8Array;
}): Promise<PairTransfer> {
  const info = pairTransferInfo(args.userId, args.nonce, args.newDevicePub, args.oldDevicePub);
  const key = await pairTransferKey(args.newDevicePriv, args.oldDevicePub, args.enc, info);
  const parsed = JSON.parse(fromUtf8(await aesOpen(key, args.ct, info))) as { ak?: unknown; trust?: unknown };
  if (typeof parsed.ak !== "string") throw new E2eError("format");
  return {
    ak: deserializeAccountKey(fromB64url(parsed.ak)),
    trust: typeof parsed.trust === "string" ? parsed.trust : null,
  };
}

// --- Private answers („Fragen an …“ Etappe 5, docs/fragen-an-etappe5-entwurf.md §16) ---
// A private answer is a scope of its own (`answer`, 0213) held only by the
// holders its ORIGIN names. Its key goes to them WITHOUT a card only on these
// signed statements — never on what the server claims. Fields that are absent
// are "" (no narrator, a removed trustee), never left out.

/**
 * „This private answer belongs to this interview; I recorded it, and this key is
 * its narrator (or none)“ — signed by the recorder when the answer is made (§16.2).
 * It fixes the holders: a guest invited later is named in no earlier origin (R3-1).
 * `trusteeSeq`: the chooser's trustee choice number when it was made (M1, review
 * round 4) — no lower choice ever counts for this answer, whatever a server shows
 * a fresh device later.
 */
export type AnswerOriginStatement = {
  storyId: string;
  interviewId: string;
  recorder: string;
  recorderIdentity: string;
  narrator: string;
  narratorIdentity: string;
  narratorFingerprint: string;
  trusteeSeq: number;
  /**
   * P10-1 (tenth round): the commitment of the answer's FIRST key (version 1),
   * made before the origin is signed. Every device checks it against the key it
   * actually opens — a member who signs an origin of her own for someone else's
   * answer never holds that key.
   */
  firstKeyCommit: Uint8Array;
};
const CTX_ANSWER_ORIGIN = "fm/answer-origin/v3";

function originFields(s: AnswerOriginStatement) {
  return [
    s.storyId,
    s.interviewId,
    s.recorder,
    s.recorderIdentity,
    s.narrator,
    s.narratorIdentity,
    s.narratorFingerprint,
    s.trusteeSeq,
    s.firstKeyCommit,
  ] as const;
}

export function signAnswerOrigin(recorderAk: AccountKey, s: AnswerOriginStatement): Bytes {
  return sign(recorderAk.edSk, CTX_ANSWER_ORIGIN, ...originFields(s));
}

export function verifyAnswerOrigin(recorderPub: PublicAccountKey, s: AnswerOriginStatement, sig: Uint8Array): boolean {
  return verify(recorderPub.edPk, sig, CTX_ANSWER_ORIGIN, ...originFields(s));
}

const CTX_ANSWER_ID = "fm/answer-id/v1";

/**
 * P11-2 to P11-4 (eleventh round): a private answer's id IS its origin — a UUIDv8
 * from a hash over every origin field but the id itself, the first key's
 * commitment included. The recording device makes the id this way, every device
 * recomputes it: one id, one origin. A forged origin (another recorder, another
 * first key) is another answer, to which no real envelope is bound.
 */
export async function answerIdFor(s: Omit<AnswerOriginStatement, "storyId">): Promise<string> {
  const h = await sha256(
    encodeFields(
      CTX_ANSWER_ID,
      s.interviewId,
      s.recorder,
      s.recorderIdentity,
      s.narrator,
      s.narratorIdentity,
      s.narratorFingerprint,
      s.trusteeSeq,
      s.firstKeyCommit,
    ),
  );
  const b = h.slice(0, 16);
  b[6] = (b[6] & 0x0f) | 0x80; // version 8
  b[8] = (b[8] & 0x3f) | 0x80; // RFC 9562 variant
  const hex = [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

/**
 * „Number `seq` of MY trustee choices in this interview: this key“ — signed by
 * the chooser of the answers it applies to (their narrator, without one their
 * recorder; G1). A device takes no lower number than it has seen per chooser
 * (replay of an earlier, removed trustee).
 */
export type AnswerTrusteeStatement = { interviewId: string; seq: number; trustee: string; trusteeIdentity: string; fingerprint: string };
const CTX_ANSWER_TRUSTEE = "fm/answer-trustee/v1";

export function signAnswerTrustee(signerAk: AccountKey, s: AnswerTrusteeStatement): Bytes {
  return sign(signerAk.edSk, CTX_ANSWER_TRUSTEE, s.interviewId, s.seq, s.trustee, s.trusteeIdentity, s.fingerprint);
}

export function verifyAnswerTrustee(signerPub: PublicAccountKey, s: AnswerTrusteeStatement, sig: Uint8Array): boolean {
  return verify(signerPub.edPk, sig, CTX_ANSWER_TRUSTEE, s.interviewId, s.seq, s.trustee, s.trusteeIdentity, s.fingerprint);
}

/**
 * „Yes, I am the trustee of this chooser's choice number `seq`“ (M5) — signed by
 * the trustee with the very key the choice names. It names the chooser, so the
 * server cannot move a yes given to one chooser onto another's choice (§16.3).
 */
export type AnswerTrusteeAcceptStatement = { interviewId: string; chooser: string; seq: number; trustee: string; trusteeIdentity: string };
const CTX_ANSWER_TRUSTEE_ACCEPT = "fm/answer-trustee-accept/v2";

export function signAnswerTrusteeAccept(trusteeAk: AccountKey, s: AnswerTrusteeAcceptStatement): Bytes {
  return sign(trusteeAk.edSk, CTX_ANSWER_TRUSTEE_ACCEPT, s.interviewId, s.chooser, s.seq, s.trustee, s.trusteeIdentity);
}

export function verifyAnswerTrusteeAccept(trusteePub: PublicAccountKey, s: AnswerTrusteeAcceptStatement, sig: Uint8Array): boolean {
  return verify(trusteePub.edPk, sig, CTX_ANSWER_TRUSTEE_ACCEPT, s.interviewId, s.chooser, s.seq, s.trustee, s.trusteeIdentity);
}

/**
 * „I, its narrator, confirm this origin“ (R6-5, sixth round) — over the exact
 * origin signature. A fresh device of the recorder (after „Neu anfangen“), that
 * cannot check her old key itself, takes the origin through the narrator it
 * knows as this interview's guest.
 */
export type AnswerOriginAckStatement = { storyId: string; interviewId: string; originSig: Uint8Array };
const CTX_ANSWER_ORIGIN_ACK = "fm/answer-origin-ack/v1";

export function signAnswerOriginAck(narratorAk: AccountKey, s: AnswerOriginAckStatement): Bytes {
  return sign(narratorAk.edSk, CTX_ANSWER_ORIGIN_ACK, s.storyId, s.interviewId, s.originSig);
}

export function verifyAnswerOriginAck(narratorPub: PublicAccountKey, s: AnswerOriginAckStatement, sig: Uint8Array): boolean {
  return verify(narratorPub.edPk, sig, CTX_ANSWER_ORIGIN_ACK, s.storyId, s.interviewId, s.originSig);
}

/**
 * „I release this private answer to its interview“ — signed by its narrator;
 * once she has no access any more, by the trustee or the recorder (F4, N-12).
 * Only then does a holder's device hand the answer's key on the way it hands on
 * the interview's; the server's released_at alone moves nothing.
 */
export type AnswerReleaseStatement = { storyId: string; interviewId: string };
const CTX_ANSWER_RELEASE = "fm/answer-release/v1";

export function signAnswerRelease(signerAk: AccountKey, s: AnswerReleaseStatement): Bytes {
  return sign(signerAk.edSk, CTX_ANSWER_RELEASE, s.storyId, s.interviewId);
}

export function verifyAnswerRelease(signerPub: PublicAccountKey, s: AnswerReleaseStatement, sig: Uint8Array): boolean {
  return verify(signerPub.edPk, sig, CTX_ANSWER_RELEASE, s.storyId, s.interviewId);
}

// --- Tag blind index ------------------------------------------------------------
// Lives in ./tagIndex (light: no HPKE, no curves), so the tag writes may import
// it statically. Re-exported here for the existing importers.
export { normalizeTag, tagIndex, tagIndexKey } from "./tagIndex";

/**
 * „This release held when my device checked it“ (P8-1, eighth round) — over the
 * exact release signature, by a holder whose device verified the release against
 * the state of its day. A fresh device for which that state has moved on (the
 * releaser started over, the narrator was invited again, the trustee changed)
 * takes the release through someone it trusts — for READING only, never to hand
 * the key on. It covers the origin too (P9-4): with the recorder's account gone,
 * a new member who never knew her still learns which answer was released.
 */
export type AnswerReleaseAckStatement = { storyId: string; interviewId: string; originSig: Uint8Array; releaseSig: Uint8Array };
const CTX_ANSWER_RELEASE_ACK = "fm/answer-release-ack/v1";

export function signAnswerReleaseAck(ak: AccountKey, s: AnswerReleaseAckStatement): Bytes {
  return sign(ak.edSk, CTX_ANSWER_RELEASE_ACK, s.storyId, s.interviewId, s.originSig, s.releaseSig);
}

export function verifyAnswerReleaseAck(pub: PublicAccountKey, s: AnswerReleaseAckStatement, sig: Uint8Array): boolean {
  return verify(pub.edPk, sig, CTX_ANSWER_RELEASE_ACK, s.storyId, s.interviewId, s.originSig, s.releaseSig);
}

/**
 * „This account key of mine signs nothing any more“ (P9-5, §28) — signed by the key
 * itself when its account is deleted. Its public half may stay as a tombstone (P8-4)
 * to CHECK what it signed back then; a device that sees this revocation gives it no
 * authority for anything new (a release, a choice) — so a thief with the old device
 * and a server cannot use it.
 */
export type KeyRevokeStatement = { userId: string; identityId: string };
const CTX_KEY_REVOKE = "fm/key-revoke/v1";

export function signKeyRevoke(ak: AccountKey, s: KeyRevokeStatement): Bytes {
  return sign(ak.edSk, CTX_KEY_REVOKE, s.userId, s.identityId);
}

export function verifyKeyRevoke(pub: PublicAccountKey, s: KeyRevokeStatement, sig: Uint8Array): boolean {
  return verify(pub.edPk, sig, CTX_KEY_REVOKE, s.userId, s.identityId);
}
