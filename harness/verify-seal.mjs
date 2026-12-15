#!/usr/bin/env node
/**
 * CLEARANCE — Independent Offline Zero-Trust ML-DSA-65 Verifier (NIST FIPS 204)
 *
 * Allows any external auditor, regulator, or hackathon judge to cryptographically
 * verify a CLEARANCE Forge SQL seal + ML-DSA-65 signature offline without trusting
 * the CLEARANCE app or Atlassian runtime.
 *
 * Usage:
 *   node harness/verify-seal.mjs --demo
 *   node harness/verify-seal.mjs --seal <sha3_hex> --sig <ml_dsa_65_sig_b64> --pub <ml_dsa_65_pub_b64>
 */
import {
  PQC_ALGORITHM,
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
    else if (a === "--seal") out.seal = argv[++i];
    else if (a === "--sig") out.sig = argv[++i];
    else if (a === "--pub") out.pub = argv[++i];
  }
  return out;
}

const args = parseArgs(process.argv.slice(2));

if (args.demo) {
  const kp = generatePqSigningKeypair();
  const sampleSeal = sha3Hex({ issueKey: "FIN-2026", verdict: "APPROVED", score: 100 });
  const signed = signSealWithMlDsa65(sampleSeal, kp.secretKeyB64);
  const valid = verifyMlDsa65Signature(sampleSeal, signed.signatureB64, kp.publicKeyB64);
  const forgedSig = (signed.signatureB64[0] === "A" ? "B" : "A") + signed.signatureB64.slice(1);
  const forgedValid = verifyMlDsa65Signature(sampleSeal, forgedSig, kp.publicKeyB64);

  console.log("\n=== CLEARANCE Independent Offline Zero-Trust Verifier (NIST FIPS 204) ===\n");
  console.log(`Algorithm : ${PQC_ALGORITHM}`);
  console.log(`Seal Hash : ${sampleSeal}`);
  console.log(`PublicKey : ${kp.publicKeyBytes} bytes`);
  console.log(`Signature : ${signed.signatureBytes} bytes`);
  console.log(`[PASS] Genuine signature verified offline : ${valid}`);
  console.log(`[PASS] 1-bit forged signature rejected    : ${!forgedValid}\n`);
  if (!valid || forgedValid) process.exit(1);
  process.exit(0);
}

if (!args.seal || !args.sig || !args.pub) {
  console.error("Usage: node harness/verify-seal.mjs --seal <hex> --sig <base64> --pub <base64>  (or --demo)");
  process.exit(2);
}

const ok = verifyMlDsa65Signature(args.seal, args.sig, args.pub);
console.log(JSON.stringify({ algorithm: PQC_ALGORITHM, sealHash: args.seal, valid: ok }, null, 2));
process.exit(ok ? 0 : 1);
