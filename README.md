**Khipu: the estate's receipt-chain consensus layer — an append-only, hash-linked ledger whose integrity any third party can verify offline.**

Demo: https://a-11-oy.com · Verify in 60s: `git clone https://github.com/szl-holdings/khipu-consensus && cd khipu-consensus && python -m pytest -q`

> **SZL Holdings** · Doctrine v11 · Λ = Conjecture 1 (advisory, never "green"/theorem) · canonical [a-11-oy.com](https://a-11-oy.com)

<!-- szl-investor-header -->
<div align="center">

# khipu-consensus

### Turns a chain of AI governance checks into a tamper-evident group decision — at least 3 of 4 independent witnesses must cryptographically agree before any action is allowed. Safety/liveness are Conjecture 2 / Conjecture 3 (proof-deferred, NOT proven).

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg?style=flat-square)](LICENSE) [![Build](https://github.com/szl-holdings/khipu-consensus/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/szl-holdings/khipu-consensus/actions/workflows/ci.yml) [![Doctrine v11](https://img.shields.io/badge/Doctrine-v11_LOCKED-3b82f6?style=flat-square)](https://github.com/szl-holdings/.github/tree/main/doctrine) [![SLSA](https://img.shields.io/badge/SLSA-L1_honest-22c55e?style=flat-square)](https://slsa.dev/spec/v1.0/levels)

[Docs](https://szl-holdings.github.io/docs-site) · [Quickstart](https://szl-holdings.github.io/docs-site/quickstart) · [SZL Holdings](https://a-11-oy.com)

</div>

<!-- szl:header v1 -->
<!-- Native identity: szl-brand@4309f6fce89179331b0b3ed8c99494e76c5be256; Orbit v2 icon. -->
<p>
  <a href="https://github.com/szl-holdings">
    <img src="https://raw.githubusercontent.com/szl-holdings/szl-brand/4309f6fce89179331b0b3ed8c99494e76c5be256/kit/logos/orbit-v2/suite/szl-icon-32.svg" alt="SZL Holdings — Orbit v2" width="32" height="32" />
  </a>
</p>

**Control before action. Evidence after.**

[Product](https://a-11-oy.com) · [Proof](https://a11oy.net) · [GitHub organization](https://github.com/szl-holdings)
<!-- /szl:header -->

## Scope and data boundary

This is a public repository for an append-only, hash-linked receipt-chain ledger and witnessed AI-governance agreement. The excerpt does not state whether the repository is non-clinical, whether it accepts PHI or patient data, or whether it is synthetic-only; these properties are UNKNOWN.

## 💡 Why it matters

It removes the single point of failure in AI governance: no one component (and no one compromised key) can wave an action through. Every approved action carries independently verifiable signatures, so auditors can prove after the fact exactly who agreed and why.

## ▶️ Live demo

This is a **public** repository. The interactive BFT 3-of-4 witnessed-consensus
demo Space (formerly `SZLHOLDINGS/khipu-constellation`, a 3D BFT mesh
visualization with real in-browser SHA-256) has been **REMOVED** from the Hub —
it is not private, it no longer exists (verified via HF API 2026-11-04 with an
org-admin token: HTTP 404, identical to a never-created name; absent from the
`SZLHOLDINGS` spaces listing). See
[docs.szlholdings.com](https://szl-holdings.github.io/docs-site) for the public product walkthrough.

## ⚡ Quick start (30 seconds)

## What this is NOT

- Safety and liveness are not proven; they are Conjecture 2 and Conjecture 3 and remain proof-deferred.
- Λ is not a theorem or a "green" result; it is Conjecture 1 and is advisory.
- The implementation does not by itself establish third-party deployment, interoperability, or production qualification; it demonstrates a 3-of-4 DSSE/ECDSA-P256 agreement protocol.
- An action is not canonical with 2-of-4 or fewer signatures; those cases are rejected. Canonical status requires at least three valid `allow` signatures over the same action.
- The former interactive BFT 3-of-4 witnessed-consensus demo Space is not available; it has been removed and no longer exists.

```bash
git clone https://github.com/szl-holdings/khipu-consensus.git
cd khipu-consensus
make quickstart   # or: see docs.szlholdings.com/quickstart
```

## 🔍 How it works

In two sentences: this component is part of SZL's governed-AI mesh — it enforces policy and emits signed, replayable audit receipts so every AI action can be verified after the fact. The full mathematical foundation, formal proofs, and protocol details are documented below and in the [technical docs](https://szl-holdings.github.io/docs-site).

---

<details>
<summary><strong>📐 Full technical detail, math, and proofs (the proof, not the pitch)</strong></summary>

# Khipu Consensus — BFT 3-of-4 multi-party signed agreement

> The category SZL builds: **multi-party-witnessed AI.** Turn a chain of
> governance "organs" into a **Byzantine-fault-tolerant multi-signature
> agreement**. Each witness signs an action hash with its **own** ECDSA-P256 key.
> **≥ 3 valid `allow` signatures over the same action ⇒ canonical.** 2-of-4 or
> fewer ⇒ **rejected**.
>
> This implementation demonstrates a 3-of-4 DSSE/ECDSA-P256 agreement protocol; it does not by itself establish third-party deployment, interoperability, or production qualification.

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

This is the open-source reference for the consensus protocol that powers SZL
Holdings' Khipu receipts. It is named for the Inka *khipu* (knotted-cord record),
used here purely as a **brand**; the protocol itself is standard DSSE + cosign +
BFT quorum counting.

## The idea in one paragraph

A single AI action (e.g. "select this effector", "approve this transaction") is
hashed to a 32-byte `action_hash`. The hash is sent **in parallel** to `n`
independent witnesses. Each witness runs its own governance check and returns a
**DSSE-signed verdict** (`allow` or `block`) signed with its **own keyid**
(`<witness>-cosign`). A verifier counts how many signatures (a) cryptographically
verify against that witness's published public key, (b) carry an `allow` verdict,
and (c) are over the **exact** `action_hash`. If the count reaches the
`threshold`, the action is **canonical**; otherwise it is **rejected**. With
`n = 4, threshold = 3` the protocol tolerates exactly one faulty / Byzantine /
unavailable witness (the classic `n ≥ 3f + 1` bound for a witness quorum).

```
            ┌──────────┐   sign(action_hash, gate-cosign)   
   action ─▶│ Witness1 │───────────────────────────────┐
      │     └──────────┘                                │
      │     ┌──────────┐   sign(action_hash, memory-cosign) 
      ├────▶│ Witness2 │───────────────────────────────┤
      │     └──────────┘                                ▼
      │     ┌──────────┐   sign(action_hash, a11oy-cosign)   ┌───────────────┐
      ├────▶│  a11oy   │──────────────────────────────────▶ │  tally(≥3/4)? │
      │     └──────────┘                                     └───────┬───────┘
      │     ┌──────────┐   sign(action_hash, killinchu-cosign)       │
      └────▶│Killinchu │───────────────────────────────────────────▶│
            └──────────┘                              canonical ◀────┘────▶ rejected
```

## Why every signature is real

Each per-witness signature is **ECDSA-P256-SHA256 over the DSSE Pre-Authentication
Encoding (PAE)** of the canonical-JSON verdict statement. It is therefore
verifiable by the [Sigstore Cosign](https://docs.sigstore.dev/cosign) CLI:

```bash
cosign verify-blob --key gate-cosign.pub --signature sig.b64 --insecure-ignore-tlog pae.bin
# Verified OK
```

…and by plain OpenSSL (`openssl dgst -sha256 -verify gate-cosign.pub -signature sig.bin pae.bin`).

## Implementations

| Language   | Path          | Verify | Sign | Tests |
|------------|---------------|:------:|:----:|:-----:|
| Python     | `python/`     | ✓      | ✓    | `python/tests` |
| TypeScript | `typescript/` | ✓      | ✓    | `typescript/test` |
| Go         | `go/`         | ✓      | —    | `go/consensus_test.go` |

All three verify the **same** deterministic vectors in [`testdata/vectors.json`](testdata/vectors.json).

The raw tally requires positive integer quorum counts with
`1 <= threshold <= n`. Invalid counts return `rejected` with zero counted
signatures and an empty check list before signature verification. Python and
TypeScript also reject Boolean, fractional, non-finite and non-numeric counts;
Go's count parameters are statically typed integers. Shared boundary cases live
in [`testdata/quorum-counts.json`](testdata/quorum-counts.json).

The Python coordinator raises `ValueError` for invalid quorum counts before
requesting any witness signatures. Registry loading preserves the configured
threshold type rather than coercing strings, Booleans or fractions to integers.
These checks validate count shape only: the caller must still supply trusted
witness identities and policy. They do not establish BFT safety or liveness.

### Quick start (Python)

```python
import json
from khipu_consensus import tally
v = json.load(open("testdata/vectors.json"))
r = tally(v["action_hash"], v["cases"][0]["signatures"], v["pubkeys"], threshold=3, n=4)
print(r.khipu_consensus, r.decision)   # 4-of-4 canonical
```

## DSSE PAE (the exact bytes signed)

```
PAE(type, body) = "DSSEv1" SP LEN(type) SP type SP LEN(body) SP body
SIGNATURE       = ECDSA_P256_SHA256( PAE("application/vnd.szl.khipu.organ-verdict+json", canonical_json(statement)) )
```

`canonical_json` = JSON with sorted keys, compact separators (`,`/`:`), UTF-8.

## Formal model

The safety and liveness properties are formalised in Lean 4 (see
[`docs/FORMAL.md`](docs/FORMAL.md)) as **Conjecture 2** (`khipu_consensus_safety`)
and **Conjecture 3** (`khipu_consensus_liveness`). They are **proof-deferred**
(tracked, not theorems) — siblings of SZL's Λ Conjecture. The decidable counting
predicates and the canonicity decision are fully proved.

## Honesty

- Witness **public** keys live in `testdata/vectors.json` (and `testdata/*.test.pub`) and are **TEST-ONLY**.
  Matching **private** keys are deliberately **not committed** (doctrine: never commit a private key); see
  [`testdata/REGEN.md`](testdata/REGEN.md) to regenerate throwaway keys locally — the vector suite is verify-only and needs no private key.
- This repo is the **protocol**, not the witnesses. Production witnesses run their
  own governance brains and publish their own per-witness public keys.
- Sigstore Rekor transparency-log anchoring is supported via DSSE bundles; the
  level of multi-sig support depends on your Rekor version (≥ v0.10 for DSSE
  bundles). See [`docs/REKOR.md`](docs/REKOR.md).

## License

Apache-2.0 © 2026 Lutar, Stephen P. — SZL Holdings. ORCID 0009-0001-0110-4173.

*Authored by Yachay. Co-Authored-By: Perplexity Computer Agent.*


</details>

<!-- szl-doctrine-footer -->

---

### Citation & doctrine

Cite this work via [`CITATION.cff`](CITATION.cff). Math foundations: [szl-papers](https://github.com/szl-holdings/szl-papers) · [lutar-lean](https://github.com/szl-holdings/lutar-lean) (kernel `c7c0ba17`).

<sub>Λ Conjecture 1 (not a theorem) · 749/14/163 v11 LOCKED (kernel `c7c0ba17`) · SLSA L1 honest · Section 889 = 5 vendors · [SZL Holdings](https://a-11-oy.com) · Apache-2.0 code · CC-BY-4.0 papers</sub>

*Signed-off-by: Stephen Lutar <stephenlutar2@gmail.com>*

---

**Explore the SZL estate:** [a11oy console](https://a-11-oy.com) · [LLM Router](https://github.com/szl-holdings/szl-router) · [Receipt format spec](https://github.com/szl-holdings/governed-receipt-spec) · [Lean proofs](https://github.com/szl-holdings/lutar-lean) · [Docs](https://github.com/szl-holdings/docs-site) · [🤗 SZLHOLDINGS](https://huggingface.co/SZLHOLDINGS)

## Commercial support

khipu-consensus is open source under Apache-2.0. Commercial licensing, dedicated support, and governed-AI estate integration are available through SZL Holdings - contact stephenlutar2@gmail.com. Sponsor development at https://github.com/sponsors/stephenlutar2-hash.
