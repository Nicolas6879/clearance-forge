#!/usr/bin/env node
/**
 * CLEARANCE — Independent Offline Zero-Trust Verifier (SHA3-256 + NIST FIPS 204 ML-DSA-65)
 *
 * Allows any external auditor, regulator, or hackathon judge to independently verify:
 *   1. Full canonical SHA3-256 seal recomputation from raw attestation fields (score, verdict, rationale, etc.)
 *   2. Cryptographic NIST FIPS 204 ML-DSA-65 signature over that recomputed seal
 *   3. Optional pinned site public key / SHA3-256 key fingerprint check (--pinned-pub / --pinned-fp)
 *
 * Usage:
 *   node harness/verify-seal.mjs --demo
 *   node harness/verify-seal.mjs --record-b64 <base64_record_json> [--pinned-pub <b64>] [--pinned-fp <sha3_hex>]
 *   node harness/verify-seal.mjs --seal <sha3_hex> --sig <ml_dsa_65_sig_b64> --pub <ml_dsa_65_pub_b64>
 */
import {
  GENESIS_HASH,
  PQC_ALGORITHM,
  computeChainSealHash,
  generatePqSigningKeypair,
  sha3Hex,
  signSealWithMlDsa65,
  verifyMlDsa65Signature
} from "../src/core/crypto.js";

function parseArgs(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--demo") out.demo = true;
    else if (a === "--record-b64") out.recordB64 = argv[++i];
    else if (a === "--pinned-pub") out.pinnedPub = argv[++i];
    else if (a === "--pinned-fp") out.pinnedFp = argv[++i];
    else if (a === "--seal") out.seal = argv[++i];
    else if (a === "--sig") out.sig = argv[++i];
    else if (a === "--pub") out.pub = argv[++i];
  }
  return out;
}

export function verifyOfflineAttestationRecord(record, { pinnedPub = null, pinnedFp = null } = {}) {
  const recomputedSeal = computeChainSealHash({
    issueKey: record.issueKey,
    projectKey: record.projectKey,
    policyPack: record.policyPack,
    score: record.score,
    verdict: record.verdict,
    evidenceHash: record.evidenceHash,
    prevHash: record.prevHash || GENESIS_HASH,
    attestedBy: record.attestedBy,
    attestedAt: record.attestedAt,
    rationale: record.rationale || ""
  });

  const hashMatches = recomputedSeal === record.sealHash;
  const pubToUse = pinnedPub || record.pqcPublicKey;
  const keyFingerprint = sha3Hex(pubToUse || "");
  const pinnedPubMatches = pinnedPub ? record.pqcPublicKey === pinnedPub : true;
  const pinnedFpMatches = pinnedFp ? keyFingerprint.toLowerCase() === String(pinnedFp).toLowerCase() : true;
  const sigValid = hashMatches && pinnedPubMatches && pinnedFpMatches
    ? verifyMlDsa65Signature(recomputedSeal, record.pqcSignature, pubToUse)
    : false;

  return {
    valid: Boolean(hashMatches && pinnedPubMatches && pinnedFpMatches && sigValid),
    algorithm: PQC_ALGORITHM,
    recomputedSealHash: recomputedSeal,
    claimedSealHash: record.sealHash,
    hashMatches,
    pinnedPubMatches,
    pinnedFpMatches,
    sigValid,
    publicKeyFingerprint: keyFingerprint
  };
}

const isMain = process.argv[1] && import.meta.url.endsWith(process.argv[1].replace(/\\/g, "/").split("/").pop());

if (isMain) {
  const args = parseArgs(process.argv.slice(2));

  if (args.demo) {
    const kp = generatePqSigningKeypair();
    const fp = sha3Hex(kp.publicKeyB64);
    const fields = {
      issueKey: "FIN-2026",
      projectKey: "FIN",
      policyPack: "FINTECH_PCI_SOC2",
      score: 100,
      verdict: "APPROVED",
      evidenceHash: sha3Hex({ spec: "SOP-42", approved: true }),
      prevHash: GENESIS_HASH,
      attestedBy: "Sec Lead [u-sec]",
      attestedAt: "2026-12-15T12:00:00.000Z",
      rationale: "Q4 PCI-DSS release board sign-off"
    };
    const sealHash = computeChainSealHash(fields);
    const signed = signSealWithMlDsa65(sealHash, kp.secretKeyB64);
    const fullRecord = { ...fields, sealHash, pqcPublicKey: kp.publicKeyB64, pqcSignature: signed.signatureB64 };

    const genuineRes = verifyOfflineAttestationRecord(fullRecord, { pinnedFp: fp });
    const tamperedFieldRes = verifyOfflineAttestationRecord({ ...fullRecord, score: 99 }, { pinnedFp: fp });
    const rogueKp = generatePqSigningKeypair();
    const rogueRes = verifyOfflineAttestationRecord(fullRecord, { pinnedPub: rogueKp.publicKeyB64 });

    console.log("\n=== CLEARANCE Independent Offline Zero-Trust Verifier (SHA3-256 + NIST FIPS 204) ===\n");
    console.log(`Algorithm   : ${PQC_ALGORITHM}`);
    console.log(`Seal Hash   : ${sealHash}`);
    console.log(`Key FP      : ${fp}`);
    console.log(`PublicKey   : ${kp.publicKeyBytes} bytes | Signature: ${signed.signatureBytes} bytes`);
    console.log(`[PASS] Full record hash recomputation + ML-DSA-65 + pinned FP : ${genuineRes.valid}`);
    console.log(`[PASS] Tampered field (score 100->99) rejected offline        : ${!tamperedFieldRes.valid}`);
    console.log(`[PASS] Rogue/unpinned site public key rejected offline        : ${!rogueRes.valid}\n`);

    if (!genuineRes.valid || tamperedFieldRes.valid || rogueRes.valid) process.exit(1);
    process.exit(0);
  }

  if (args.recordB64) {
    const parsed = JSON.parse(Buffer.from(args.recordB64, "base64").toString("utf8"));
    const res = verifyOfflineAttestationRecord(parsed, {
      pinnedPub: args.pinnedPub || null,
      pinnedFp: args.pinnedFp || null
    });
    console.log(JSON.stringify(res, null, 2));
    process.exit(res.valid ? 0 : 1);
  }

  if (!args.seal || !args.sig || !args.pub) {
    console.error("Usage: node harness/verify-seal.mjs --record-b64 <b64> [--pinned-fp <sha3_hex>] | --seal <hex> --sig <b64> --pub <b64> | --demo");
    process.exit(2);
  }

  const ok = verifyMlDsa65Signature(args.seal, args.sig, args.pub);
  console.log(JSON.stringify({ algorithm: PQC_ALGORITHM, sealHash: args.seal, publicKeyFingerprint: sha3Hex(args.pub), valid: ok }, null, 2));
  process.exit(ok ? 0 : 1);
}
