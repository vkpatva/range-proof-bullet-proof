# Simplified Bulletproof Range Proof

A JavaScript implementation of a simplified Bulletproof range proof that proves a committed value lies in the range **0 < v < 2¹⁰** (1024) without revealing the value itself.

## Overview

This project implements the core ideas from the [Bulletproofs paper](https://eprint.iacr.org/2017/1066) by Bünz et al. It allows a **prover** to convince a **verifier** that a secret value `v` lies within a certain range, while revealing nothing about `v` except that it satisfies the range constraint. This is essential for confidential transactions (e.g., in Monero) where amounts must be proven valid without being disclosed.

## Concepts

### 1. Pedersen Commitments

A Pedersen commitment hides a value `v` using randomness `r`:

```
Commit(v, r) = v·G + r·H
```

- **G** and **H** are independent elliptic curve generators (secp256k1 in this implementation)
- **v** is the value we want to hide
- **r** (or γ) is a blinding factor that makes the commitment hiding
- Given only the commitment **V**, one cannot determine `v` (hiding)
- The prover cannot change `v` after committing without breaking the proof (binding)

### 2. The Range Proof Problem

We want to prove: **"I know a value v such that 0 < v < 2ⁿ"** (here n = 10, so v ∈ {1, 2, …, 1023}).

We cannot simply reveal `v` — that would defeat the purpose. Instead, we use zero-knowledge techniques to prove the range constraint without leaking `v`.

### 3. Bit Decomposition

The key trick is to write `v` as a sum of bits:

```
v = a₀·2⁰ + a₁·2¹ + a₂·2² + … + aₙ₋₁·2ⁿ⁻¹
```

Let **a_L** = (a₀, a₁, …, aₙ₋₁) be the bit vector. Then:

```
⟨a_L, 2ⁿ⟩ = v   where 2ⁿ = (2⁰, 2¹, …, 2ⁿ⁻¹)
```

To ensure each aᵢ is 0 or 1, we define **a_R = a_L − 1** and use:

```
a_L ∘ a_R = 0   (Hadamard product)
```

This holds only when each aᵢ ∈ {0, 1}.

### 4. Polynomials and the Inner Product

The prover constructs blinded polynomials:

```
l(X) = a_L − z·1_n + s_L·X
r(X) = yⁿ ∘ (a_R + z·1_n + s_R·X) + z²·2ⁿ
```

Their inner product is a quadratic polynomial:

```
t(X) = ⟨l(X), r(X)⟩ = t₀ + t₁·X + t₂·X²
```

The constant term **t₀ = z²·v + δ(y,z)** encodes the value `v` in a way the verifier can check.

### 5. Fiat–Shamir (Non-Interactive)

Instead of an interactive protocol, we use the Fiat–Shamir heuristic to derive challenges from a hash:

```
y = H(V, A, S)
z = H(V, A, S, y)
x = H(T₁, T₂)
```

Both prover and verifier compute the same challenges, making the proof non-interactive.

### 6. Binding the Proof to the Commitment

The proof is cryptographically bound to **V** because:

1. **V** is hashed into the challenges y and z
2. **V** appears directly in the verification equation: `z²·V + δ·G + T₁ˣ + T₂ˣ²`
3. **v** is embedded in t₀, and **γ** (from V) is embedded in τₓ

You cannot use a proof generated for one commitment with a different commitment — verification will fail.

## Protocol Summary

| Step | Prover | Verifier |
|------|--------|----------|
| 1 | Commit to v: V = v·G + γ·H | Receives V |
| 2 | Decompose v into bits a_L, a_R = a_L − 1 | — |
| 3 | Commit to vectors: A, S | Receives A, S |
| 4 | Compute challenges y, z from H(V, A, S) | Recomputes y, z, checks match |
| 5 | Build l(X), r(X), t(X); commit T₁, T₂ | Receives T₁, T₂ |
| 6 | Compute challenge x from H(T₁, T₂) | Recomputes x |
| 7 | Evaluate l(x), r(x), t_x; compute τₓ, μ | — |
| 8 | Output proof (V, A, S, T₁, T₂, l, r, τₓ, μ, t_x, …) | Verifies 3 equations |

## Verification Equations

The verifier checks:

1. **Polynomial commitment**:  
   `t_x·G + τₓ·H = z²·V + δ·G + T₁ˣ + T₂ˣ²`

2. **Vector consistency**:  
   `⟨l,G⟩ + ⟨r,H'⟩` matches the value derived from A, S, V and challenges

3. **Inner product**:  
   `⟨l, r⟩ = t_x`

If all three hold, the proof is **VALID**.

## Installation

```bash
npm install
```

## Usage

### Generate a proof

```bash
# Prove v = 7 (default), save to proof.json
npm run prove

# Prove a specific value
npm run prove -- 500

# Direct node usage
node prover.js 123 > proof.json
```

### Verify a proof

```bash
npm run verify
# or
node verifier.js proof.json
```

Output: `VALID` or `INVALID`

### Debug mode

Enable step-by-step logging to see the calculations:

```bash
npm run prove:debug -- 5
npm run verify:debug
```

Or with environment variable:
```bash
DEBUG=1 node prover.js 5 > proof.json
DEBUG=1 node verifier.js proof.json
```

## Project Structure

```
├── prover.js      # Generates range proof for value v
├── verifier.js    # Verifies proof from proof.json
├── proof.json     # Output proof (updated by npm run prove)
├── package.json
└── README.md
```

## Dependencies

- **@noble/curves** — secp256k1 elliptic curve (Bitcoin’s curve)
- **@noble/hashes** — SHA-256 for Fiat–Shamir

## Configuration

- **Range**: 0 < v < 2¹⁰ (1024)
- **Bit length n**: 10
- **Curve**: secp256k1

## References

- [Bulletproofs: Short Proofs for Confidential Transactions and More](https://eprint.iacr.org/2017/1066) — Bünz, Bootle, Boneh, Poelstra, Wuille, Maxwell
- [ZK Security: Bulletproofs Range Proofs](https://blog.zksecurity.xyz/posts/bulletproofs-range-proofs/)
