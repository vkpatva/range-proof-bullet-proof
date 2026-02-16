#!/usr/bin/env node
/**
 * Simplified Bulletproof Range Proof - VERIFIER
 * Verifies proof that 0 < v < 2^10 (n = 10 bits).
 *
 * Verification equations:
 * 1. t_x*G + tau_x*H = z²*V + delta*G + T1^x + T2^(x²)
 * 2. P = <l,G> + <r,H'>  where P = A + x*S - mu*H - <z*1_n,G> + <z*y^n + z²*2^n,H'>
 * 3. <l,r> = t_x
 */

import { readFileSync } from "node:fs";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { hexToBytes } from "@noble/hashes/utils.js";

const Point = secp256k1.Point;
const Fn = Point.Fn;
const BASE = Point.BASE;

const DEBUG = process.env.DEBUG === "1" || process.argv.includes("--debug");
function log(...args) {
  if (DEBUG) console.error(...args);
}
function hex(s, len = 12) {
  const str = typeof s === "bigint" ? s.toString(16) : String(s);
  return str.length > len ? str.slice(0, len) + "..." : str;
}

function mod(a) {
  return Fn.create(a);
}
function add(a, b) {
  return Fn.add(a, b);
}
function sub(a, b) {
  return Fn.sub(a, b);
}
function mul(a, b) {
  return Fn.mul(a, b);
}
function inv(a) {
  return Fn.inv(a);
}
function pow(a, e) {
  return Fn.pow(a, e);
}

// =============================================================================
// HASH TO SCALAR (must match prover)
// =============================================================================
function hashToScalar(...inputs) {
  const h = sha256.create();
  for (const x of inputs) {
    if (typeof x === "bigint") h.update(new TextEncoder().encode(x.toString(16)));
    else if (x && typeof x === "object" && typeof x.toBytes === "function")
      h.update(x.toBytes(false));
    else if (typeof x === "string" && /^04[0-9a-f]+$/i.test(x))
      h.update(hexToBytes(x));
    else if (Array.isArray(x))
      h.update(new TextEncoder().encode(JSON.stringify(x)));
    else h.update(new TextEncoder().encode(String(x)));
  }
  const bytes = h.digest();
  let n = 0n;
  for (let i = 0; i < bytes.length; i++) n = (n << 8n) | BigInt(bytes[i]);
  return mod(n);
}

// =============================================================================
// GENERATORS (must match prover)
// =============================================================================
function getH() {
  const s = hashToScalar("Bulletproofs-H-domain");
  return BASE.multiply(s);
}
const H = getH();

function getGenerators(n, label) {
  const gens = [];
  for (let i = 0; i < n; i++) {
    const s = hashToScalar(`Bulletproofs-${label}-${i}`);
    gens.push(BASE.multiply(Fn.add(s, 1n)));
  }
  return gens;
}

// =============================================================================
// POINT FROM HEX (uncompressed: 04 || x || y)
// =============================================================================
function pointFromHex(hex) {
  const bytes = hexToBytes(hex);
  return Point.fromBytes(bytes);
}

// =============================================================================
// VECTOR COMMITMENT
// =============================================================================
function vecCommit(a, vecG, blinding = 0n) {
  let C = Point.ZERO;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== 0n) C = C.add(vecG[i].multiply(a[i]));
  }
  if (blinding !== 0n) C = C.add(H.multiply(blinding));
  return C;
}

// Inner product
function innerProduct(a, b) {
  return a.reduce((s, ai, i) => add(s, mul(ai, b[i])), 0n);
}

// =============================================================================
// VERIFY
// =============================================================================
const N = 10;

function verify(proof) {
  log("\n========== BULLETPROOF VERIFIER ==========\n");

  log("[1] Parse proof: V, A, S, T1, T2, tau_x, mu, t_x, l, r, challenges");
  const V = pointFromHex(proof.V);
  const A = pointFromHex(proof.A);
  const S = pointFromHex(proof.S);
  const T1 = pointFromHex(proof.T1);
  const T2 = pointFromHex(proof.T2);

  const tau_x = mod(BigInt("0x" + proof.tau_x));
  const mu = mod(BigInt("0x" + proof.mu));
  const t_x = mod(BigInt("0x" + proof.t_x));

  const l = proof.l.map((s) => mod(BigInt("0x" + s)));
  const r = proof.r.map((s) => mod(BigInt("0x" + s)));

  const y = mod(BigInt("0x" + proof.y));
  const z = mod(BigInt("0x" + proof.z));
  const x = mod(BigInt("0x" + proof.x));
  const delta = mod(BigInt("0x" + proof.delta));

  const two_n = proof.two_n.map((s) => mod(BigInt("0x" + s)));
  const y_n = proof.y_n.map((s) => mod(BigInt("0x" + s)));

  const G_vec = getGenerators(N, "G");
  const H_vec = getGenerators(N, "H");
  const H_prime = H_vec.map((Hi, i) => Hi.multiply(inv(y_n[i])));

  const z_n = Array(N).fill(z);
  const z2 = mul(z, z);

  log("\n[2] Recompute Fiat-Shamir challenges (must match proof)");
  const y_computed = hashToScalar("y", proof.V, proof.A, proof.S);
  const z_computed = hashToScalar("z", proof.V, proof.A, proof.S, y);
  const x_computed = hashToScalar("x", proof.T1, proof.T2);
  log("    y =", hex(y), y === y_computed ? "✓" : "✗");
  log("    z =", hex(z), z === z_computed ? "✓" : "✗");
  log("    x =", hex(x), x === x_computed ? "✓" : "✗");

  if (y !== y_computed || z !== z_computed || x !== x_computed) {
    log("\n[FAIL] Challenge mismatch - proof may be malformed");
    return false;
  }

  log("\n[3] Check 1: t_x*G + τ_x*H = z²*V + δ*G + T1^x + T2^(x²)");
  const safeMul = (P, s) => (s === 0n ? Point.ZERO : P.multiply(s));
  const x2 = mul(x, x);
  log("    LHS = t_x×G + τ_x×H  (t_x=" + hex(t_x) + ", τ_x=" + hex(tau_x) + ")");
  log("    RHS = z²×V + δ×G + T1^x + T2^(x²)");
  log("        = z²×V  (z²=" + hex(z2) + ")");
  log("        + δ×G   (δ=" + hex(delta) + ")");
  log("        + T1^x  (x=" + hex(x) + ")");
  log("        + T2^(x²)  (x²=" + hex(x2) + ")");
  const lhs1 = safeMul(BASE, t_x).add(safeMul(H, tau_x));
  const rhs1 = safeMul(V, z2)
    .add(safeMul(BASE, delta))
    .add(safeMul(T1, x))
    .add(safeMul(T2, x2));
  const check1 = lhs1.equals(rhs1);
  log("    LHS == RHS ?", check1 ? "✓ PASS" : "✗ FAIL");
  if (!check1) {
    log("\n[FAIL] Polynomial commitment check failed");
    return false;
  }

  log("\n[4] Check 2: P = <l,G> + <r,H'> vs A + x*S - μ*H - <z*1_n,G> + <z*y^n+z²*2^n,H'>");
  const P_computed = vecCommit(l, G_vec)
    .add(vecCommit(r, H_prime));

  const neg_zG = vecCommit(z_n.map((zi) => Fn.neg(zi)), G_vec);
  const z_y_n = Array.from({ length: N }, (_, i) => mul(z, y_n[i]));
  const z2_2n = two_n.map((ti) => mul(z2, ti));
  const rhs2_vec = z_y_n.map((zy, i) => add(zy, z2_2n[i]));
  const rhs2_commit = vecCommit(rhs2_vec, H_prime);

  log("    P_from_l_r = <l,G> + <r,H'>");
  log("    P_from_commitments = A + x×S - μ×H - <z×1_n,G> + <z×y^n + z²×2^n, H'>");
  log("        = A + " + hex(x) + "×S - " + hex(mu) + "×H - <z,G> + <z×y^n+z²×2^n, H'>");

  const P_from_commitments = A.add(safeMul(S, x))
    .add(safeMul(H, Fn.neg(mu)))
    .add(neg_zG)
    .add(rhs2_commit);

  const check2 = P_computed.equals(P_from_commitments);
  log("    P_from_l_r == P_from_commitments ?", check2 ? "✓ PASS" : "✗ FAIL");
  if (!check2) {
    log("\n[FAIL] Vector consistency check failed");
    return false;
  }

  log("\n[5] Check 3: <l,r> = t_x (inner product)");
  const ip = innerProduct(l, r);
  log("    <l,r> =", l.map((li, i) => `${hex(li)}×${hex(r[i])}`).join(" + "), "=", hex(ip));
  log("    t_x =", hex(t_x));
  const check3 = ip === t_x;
  log("    <l,r> == t_x ?", check3 ? "✓ PASS" : "✗ FAIL");
  if (!check3) {
    log("\n[FAIL] Inner product check failed");
    return false;
  }

  log("\n========== All checks passed ==========\n");
  return true;
}

// =============================================================================
// MAIN
// =============================================================================
const args = process.argv.slice(2).filter((a) => a !== "--debug");
const proofPath = args[0] || "proof.json";
let proof;
try {
  proof = JSON.parse(readFileSync(proofPath, "utf8"));
} catch (e) {
  console.error("Error reading proof:", e.message);
  process.exit(1);
}

const valid = verify(proof);
console.log(valid ? "VALID" : "INVALID");
process.exit(valid ? 0 : 1);
