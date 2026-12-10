# Poseidon2 parameters for `public_key_hash`

The canister computes the DKIM key hash committed by the Circom/Groth16 (BLS12-381) email circuits in
nihilium-zk-email: the **Nihilium suite `NIH-BLS12381-BANDERSNATCH-P2T3-v1` (id 1)**.

- **Permutation:** Poseidon2, using the HorizenLabs reference instance for BLS12-381 Fr with t = 3, d = 5, R_F = 8 and R_P = 56.
  - `horizenlabs-055bde3f/poseidon2_instance_bls12.rs` is vendored verbatim from https://github.com/HorizenLabs/poseidon2,
    commit `055bde3f4782731ba5f5ce5888a440a94327eaf3`. Licence: MIT (`LICENSE-MIT`).
  - Its sha256 is `648d7fbc7be21aac9fae3e30e79f547081daefbe1cd93930713ee31ea90adfcb`. The canister refuses any other file.
- **Sponge:** `p2-sponge-v1`, a nihilium-core specification.
  - The state starts as `[0, 0, 1·2^128 + domain·2^64 + n]`, where n is the number of inputs.
  - Inputs are absorbed two per permutation by addition, and the output is s0.
- **Key hash:**
  - Split the modulus into 17×121-bit little-endian limbs; 1024-bit keys are zero-padded.
  - Merge them pairwise into 9 elements: `limb[2i] + limb[2i+1]·2^121`.
  - Output `sponge(domain 12 = DKIM_KEY_HASH, merged)`.

The tests check:
- the upstream KAT (`kat.json`);
- nihilium-core's golden vectors (`nihilium-core-vectors.json`, from `nihilium-core/params/vectors/poseidon2.json`);
- two golden key hashes shared with nihilium-zk-email's `zk/prover`.

This replaces the BN254 Poseidon of zkemail.nr v2.0.0. Every key registered with the old hash has to be registered again.
