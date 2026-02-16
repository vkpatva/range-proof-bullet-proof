#!/usr/bin/env node
/**
 * Simplified Bulletproof Range Proof - PROVER
 * Proves 0 < v < 2^10 (n = 10 bits) without revealing v.
 *
 * Protocol (Bulletproofs paper):
 * - Pedersen commitment: Commit(v, r) = v*G + r*H
 * - Bit decomposition: a_L = bits of v, a_R = a_L - 1_n
 * - Polynomials: l(X) = a_L - z*1_n + s_L*X
 *                 r(X) = y^n ∘ (a_R + z*1_n + s_R*X) + z²*2^n
 * - t(X) = <l(X), r(X)> = t0 + t1*X + t2*X²
 * - Fiat-Shamir: y, z, x
 * - Commitments: T1 = t1*G + tau1*H, T2 = t2*G + tau2*H
 * - t_x = t(x), tau_x = z²*γ + tau1*x + tau2*x², mu = α + ρ*x
 * - Inner product: <l,r> = t_x
 */

import { secp256k1 } from "@noble/curves/secp256k1.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { randomBytes, bytesToHex } from "@noble/hashes/utils.js";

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

// Scalar field (curve order) - all arithmetic mod n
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
// HASH TO SCALAR (Fiat-Shamir)
// =============================================================================
function hashToScalar(...inputs) {
  const h = sha256.create();
  for (const x of inputs) {
    if (typeof x === "bigint") h.update(new TextEncoder().encode(x.toString(16)));
    else if (x && typeof x === "object" && typeof x.toBytes === "function")
      h.update(x.toBytes(false));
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
// GENERATORS: G = BASE, H = hash("H")*G, G_i, H_i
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
// PEDERSEN: Commit(v,r) = v*G + r*H
// =============================================================================
function pedersenCommit(v, r) {
  return BASE.multiply(v).add(H.multiply(r));
}

function vecCommit(a, vecG, blinding = 0n) {
  let C = Point.ZERO;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== 0n) C = C.add(vecG[i].multiply(a[i]));
  }
  if (blinding !== 0n) C = C.add(H.multiply(blinding));
  return C;
}

// =============================================================================
// BIT DECOMPOSITION: n=10, 0 < v < 2^10
// =============================================================================
const N = 10;

function bitsOf(v) {
  const a = [];
  let x = Number(v);
  for (let i = 0; i < N; i++) {
    a.push(BigInt(x & 1));
    x >>= 1;
  }
  return a;
}

function vecOnes(n) {
  return Array(n).fill(1n);
}
function vecPow2(n) {
  return Array.from({ length: n }, (_, i) => pow(2n, BigInt(i)));
}

// =============================================================================
// PROVE
// =============================================================================
function prove(v) {
  const vn = BigInt(v);
  if (vn <= 0n || vn >= 1024n) throw new Error("v must satisfy 0 < v < 1024");

  log("\n========== BULLETPROOF PROVER (v = " + v + ") ==========\n");

  log("[1] Bit decomposition");
  const a_L = bitsOf(vn);
  const one_n = vecOnes(N);
  const two_n = vecPow2(N);
  const a_R = a_L.map((ai, i) => sub(ai, one_n[i]));
  const ip_val = a_L.reduce((s, ai, i) => add(s, mul(ai, two_n[i])), 0n);
  log("    v =", v);
  log("    a_L = [a0,a1,a2,a3] = bits of v =", a_L.join(","));
  log("    2^n = [1,2,4,...,512]");
  log("    <a_L, 2^n> =", a_L.map((a, i) => `${a}×${two_n[i]}`).join(" + "), "=", ip_val.toString(), ip_val === vn ? "✓" : "✗");
  log("    a_R = a_L - 1 =", a_R.map((x) => (x === 0n ? "0" : "-1")).join(","));
  log("    a_L ∘ a_R = 0 (each bit 0 or 1)");

  log("\n[2] Pedersen commitment to v");
  const gamma = mod(BigInt("0x" + bytesToHex(randomBytes(32))));
  const V = pedersenCommit(vn, gamma);
  log("    γ (blinding) =", hex(gamma));
  log("    V = v*G + γ*H");

  log("\n[3] Vector commitments A, S");
  const G_vec = getGenerators(N, "G");
  const H_vec = getGenerators(N, "H");

  const alpha = mod(BigInt("0x" + bytesToHex(randomBytes(32))));
  const A = vecCommit(a_L, G_vec).add(vecCommit(a_R, H_vec)).add(H.multiply(alpha));
  log("    α =", hex(alpha));
  log("    A = <a_L,G> + <a_R,H> + α*H");

  const s_L = Array.from({ length: N }, () => mod(BigInt("0x" + bytesToHex(randomBytes(8)))));
  const s_R = Array.from({ length: N }, () => mod(BigInt("0x" + bytesToHex(randomBytes(8)))));
  const rho = mod(BigInt("0x" + bytesToHex(randomBytes(32))));
  const S = vecCommit(s_L, G_vec).add(vecCommit(s_R, H_vec)).add(H.multiply(rho));
  log("    s_L =", s_L.map(hex).join(","));
  log("    s_R =", s_R.map(hex).join(","));
  log("    ρ =", hex(rho));
  log("    S = <s_L,G> + <s_R,H> + ρ*H");

  log("\n[4] Fiat-Shamir challenge y = H(V, A, S)");
  const y = hashToScalar("y", V, A, S);
  const y_n = Array.from({ length: N }, (_, i) => pow(y, BigInt(i)));
  log("    y =", hex(y));
  log("    y_n = (1, y, y², y³)");

  log("\n[5] Fiat-Shamir challenge z = H(V, A, S, y)");
  const z = hashToScalar("z", V, A, S, y);
  const z2 = mul(z, z);
  log("    z =", hex(z), "  z² =", hex(z2));

  log("\n[6] Polynomial construction");
  log("    l(X) = a_L - z*1_n + s_L*X");
  log("    r(X) = y^n ∘ (a_R + z*1_n + s_R*X) + z²*2^n");
  function lX(X) {
    return a_L.map((ai, i) => add(sub(ai, z), mul(s_L[i], X)));
  }
  function rX(X) {
    return a_R.map((ar, i) => {
      const base = add(add(ar, z), mul(s_R[i], X));
      return add(mul(base, y_n[i]), mul(z2, two_n[i]));
    });
  }

  const l0 = lX(0n);
  const r0 = rX(0n);
  const t0 = l0.reduce((s, li, i) => add(s, mul(li, r0[i])), 0n);
  log("    l(0) =", l0.map(hex).join(","));
  log("    r(0) =", r0.map(hex).join(","));
  log("    t0 = <l(0),r(0)> =", l0.map((li, i) => `${hex(li)}×${hex(r0[i])}`).join(" + "), "=", hex(t0));

  const ip_1_y = one_n.reduce((s, oi, i) => add(s, mul(oi, y_n[i])), 0n);
  const ip_1_2 = one_n.reduce((s, oi, i) => add(s, mul(oi, two_n[i])), 0n);
  const z3 = mul(z2, z);
  const delta = sub(mul(sub(z, z2), ip_1_y), mul(z3, ip_1_2));
  log("    <1_n,y^n> =", hex(ip_1_y), "  <1_n,2^n> =", ip_1_2.toString());
  log("    δ = (z-z²)×<1,y^n> - z³×<1,2^n> =", hex(sub(z, z2)) + "×" + hex(ip_1_y) + " - " + hex(z3) + "×" + ip_1_2 + " =", hex(delta));
  log("    t0 expected = z²×v + δ =", hex(z2) + "×" + vn + " + " + hex(delta), "=", hex(add(mul(z2, vn), delta)), t0 === add(mul(z2, vn), delta) ? "✓" : "✗");

  const t2 = s_L.reduce((s, sli, i) => add(s, mul(sli, mul(s_R[i], y_n[i]))), 0n);
  const t1_cross1 = l0.reduce((s, li, i) => add(s, mul(li, mul(s_R[i], y_n[i]))), 0n);
  const t1_cross2 = s_L.reduce((s, sli, i) => add(s, mul(sli, r0[i])), 0n);
  const t1 = add(t1_cross1, t1_cross2);
  log("    t2 = <s_L, s_R∘y^n> =", hex(t2));
  log("    t1 = <l(0), s_R∘y^n> + <s_L, r(0)> =", hex(t1));
  log("    t(X) = t0 + t1*X + t2*X²");

  log("\n[7] Commitments T1, T2 = t1*G+τ1*H, t2*G+τ2*H");
  const tau1 = mod(BigInt("0x" + bytesToHex(randomBytes(32))));
  const tau2 = mod(BigInt("0x" + bytesToHex(randomBytes(32))));
  const T1 = BASE.multiply(t1).add(H.multiply(tau1));
  const T2 = BASE.multiply(t2).add(H.multiply(tau2));
  log("    τ1 =", hex(tau1), "  τ2 =", hex(tau2));
  log("    T1 = t1*G + τ1*H,  T2 = t2*G + τ2*H");

  log("\n[8] Fiat-Shamir challenge x = H(T1, T2)");
  const x = hashToScalar("x", T1, T2);
  log("    x =", hex(x));

  log("\n[9] Evaluate at x: l(x), r(x), t(x)");
  const l_x = lX(x);
  const r_x = rX(x);
  const t_x = l_x.reduce((s, li, i) => add(s, mul(li, r_x[i])), 0n);
  log("    l(x) =", l_x.map(hex).join(","));
  log("    r(x) =", r_x.map(hex).join(","));
  log("    t_x = <l(x),r(x)> =", l_x.map((li, i) => `${hex(li)}×${hex(r_x[i])}`).join(" + "), "=", hex(t_x));
  log("    Verify: t(x) = t0 + t1*x + t2*x² ?", add(add(t0, mul(t1, x)), mul(t2, mul(x, x))).toString(16).slice(0, 12) + "...", "=", hex(t_x), t_x === add(add(t0, mul(t1, x)), mul(t2, mul(x, x))) ? "✓" : "✗");

  log("\n[10] Blinding factors");
  const tau_x = add(add(mul(z2, gamma), mul(tau1, x)), mul(tau2, mul(x, x)));
  const mu = add(alpha, mul(rho, x));
  log("    τ_x = z²×γ + τ1×x + τ2×x² =", hex(z2) + "×" + hex(gamma) + " + " + hex(tau1) + "×" + hex(x) + " + " + hex(tau2) + "×" + hex(mul(x, x)), "=", hex(tau_x));
  log("    μ = α + ρ×x =", hex(alpha) + " + " + hex(rho) + "×" + hex(x), "=", hex(mu));

  log("\n[11] H' = H_i / y^i (for verification)");
  const H_prime = H_vec.map((Hi, i) => Hi.multiply(inv(y_n[i])));

  log("\n========== Proof complete ==========\n");

  function pointToHex(P) {
    const b = P.toBytes(false);
    return Array.from(b)
      .map((x) => x.toString(16).padStart(2, "0"))
      .join("");
  }

  return {
    V: pointToHex(V),
    A: pointToHex(A),
    S: pointToHex(S),
    T1: pointToHex(T1),
    T2: pointToHex(T2),
    tau_x: tau_x.toString(16),
    mu: mu.toString(16),
    t_x: t_x.toString(16),
    l: l_x.map((c) => c.toString(16)),
    r: r_x.map((c) => c.toString(16)),
    y: y.toString(16),
    z: z.toString(16),
    x: x.toString(16),
    delta: delta.toString(16),
    two_n: two_n.map((c) => c.toString(16)),
    y_n: y_n.map((c) => c.toString(16)),
  };
}

const args = process.argv.slice(2).filter((a) => a !== "--debug");
const v = args[0] ? parseInt(args[0], 10) : 7;
const proof = prove(v);
process.stdout.write(JSON.stringify(proof, null, 2));
