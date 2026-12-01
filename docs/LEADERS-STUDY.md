# LEADERS-STUDY: khipu-consensus (tranche 7b, 2026-12-01)

Status: PROPOSE-ONLY research card. Study proposal only: not an approved plan, not an implementation; nothing here authorizes any change to this repository. Merge or close is an owner decision. Scope: public-surface study (GitHub + published standards). Detection rule: every technique carries a source + an applicability test; unverifiable claims are marked unverified and not adopted.

## Repository under study (measured 2026-12-01)

khipu-consensus: the estate's receipt-chain consensus layer, an append-only hash-linked ledger whose integrity any third party can verify offline; at least 3 of 4 witness quorum; Go + Python + TypeScript implementations; docs: ADJUDICATION_INPUT_CONTRACT, ADVERSARIAL, FORMAL, REKOR, STH_V2_SECURITY_REPAIR, WITNESS_API. Fresh docs listing 2026-12-01: no study of any name; zero open PRs at qualification.

## Domain leaders (consensus / transparency / receipt chains)

L1. Certificate Transparency append-only log semantics (RFC 6962, RFC 9162). Source: https://datatracker.ietf.org/doc/html/rfc6962 . Absorb candidate: inclusion proofs and chain-head consistency checks for offline third-party verification. Test: a tampered chain must fail a consistency check; leaf-hash determinism byte-pinned.
L2. Sigstore Rekor transparency log. Source: https://github.com/sigstore/rekor . Absorb candidate: reconcile the repo's REKOR doc with Rekor semantics; entry immutability posture. Test: entry retrieval by key must be verifiable offline afterwards.
L3. IETF RATS Attested Inference Receipt (AIR), COSE/CWT profile (drafts -00 to -02). Source: https://datatracker.ietf.org/doc/html/draft-tsyrulnikov-rats-attested-inference-receipt/ . Absorb candidate: envelope alignment for adjudication-input receipts. Test: unmapped fields fail closed; quorum semantics (3-of-4) unchanged.
L4. Formal Conjectures benchmark (1,029 open Lean problems) + Axiom proof-certificate posture (watch: depth unverified). Source: https://arxiv.org/abs/2605.13171 . Absorb candidate: proof-certificate publishing pattern for the FORMAL doc's claims. Test: a published certificate is only a certificate, never authorization.

## UNAPPROVED absorb candidates (none approved by this card)

A1. Negative vectors: quorum mutation, witness substitution, chain rewrite, offline-verify failure. A2. Inclusion-proof API sketch in docs. A3. AIR crosswalk table (crosswalk not certification). A4. Adversarial-audit checklist aligned with the repo's ADVERSARIAL doc.

## Honest gaps

No adversarial audit of the quorum implementation exists at study time. Admin resistance UNVERIFIED. Benchmarks: none. Energy/carbon: UNAVAILABLE (not measured). This study is UNSIGNED, not an authorization artifact, not Khipu, not a merge approval. Same-day observations can drift; re-verify before any use.

## Doctrine preserves

Fail-closed stays the default. Lambda advisory, never green/theorem. Receipts are evidence, never authorization. MEASURED-only claims. Research pilot only; no obligation, no deadline.
