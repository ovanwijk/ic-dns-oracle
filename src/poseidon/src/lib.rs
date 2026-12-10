use ark_bls12_381::Fr;
use ark_ff::{BigInteger, PrimeField, Zero};
use num_bigint::BigUint;
use sha2::{Digest, Sha256};
use std::sync::OnceLock;

// Charged cycle for Poseidon hash operations
pub const CHARGED_CYCLE: u128 = 82_729_436;

/// Computes the DKIM key hash of the given RSA public key (modulus).
///
/// # Arguments
///
/// * `public_key_hex` - A string representing the public key in hexadecimal format.
///
/// # Returns
///
/// A result containing the hashed public key as a hexadecimal string, or an error message.
#[ic_cdk::update]
pub fn public_key_hash(public_key_hex: String) -> Result<String, String> {
    #[cfg(not(debug_assertions))]
    {
        let available_cycles = ic_cdk::api::call::msg_cycles_available128();
        if available_cycles < CHARGED_CYCLE {
            return Err("Insufficient cycles".to_string());
        }
        // Accept all available cycles.
        let accepted_cycles = ic_cdk::api::call::msg_cycles_accept128(CHARGED_CYCLE);
        if CHARGED_CYCLE != accepted_cycles {
            return Err("Fail to accept the charged cycles".to_string());
        }
    }
    _public_key_hash(public_key_hex)
}

/// Limb layout of the key hash: the modulus as 17 x 121-bit little-endian limbs (1024-bit keys
/// zero padded, so a key hashes the same in the RSA-1024 and RSA-2048 circuits).
const LIMB_BITS: usize = 121;
const LIMBS: usize = 17;

/// The DKIM key hash committed by the Circom/Groth16 (BLS12-381) email circuits:
///
///   merged[i] = limb[2i] + limb[2i+1] * 2^121   (i = 0..8, limb[17] = 0)
///   key_hash  = p2_sponge(DKIM_KEY_HASH, merged)
///
/// Reference: nihilium-zk-email zk/prover `statement::key_hash` (and the circuit
/// zk/circuits/lib/key_hash.circom); the golden vectors in the tests below are shared with it.
pub(crate) fn _public_key_hash(public_key_hex: String) -> Result<String, String> {
    // Decode the big-endian RSA modulus (dns_client sends "0x" + hex of n.to_bytes_be()).
    let hex_str = public_key_hex
        .strip_prefix("0x")
        .ok_or_else(|| "public key must be 0x-prefixed hex".to_string())?;
    let modulus_be = hex::decode(hex_str).map_err(|e| e.to_string())?;
    let n = BigUint::from_bytes_be(&modulus_be);
    if n.is_zero() {
        return Err("public key modulus is zero".to_string());
    }
    if n.bits() > 2048 {
        return Err(format!("unsupported key size: {} bits", n.bits()));
    }

    let mask = (BigUint::from(1u8) << LIMB_BITS) - 1u8;
    let limbs: Vec<BigUint> = (0..LIMBS).map(|i| (&n >> (i * LIMB_BITS)) & &mask).collect();
    let merged: Vec<Fr> = (0..9)
        .map(|i| {
            let lo = &limbs[2 * i];
            let hi = limbs.get(2 * i + 1).cloned().unwrap_or_default();
            // < 2^242, so canonical in Fr.
            Fr::from(lo + (hi << LIMB_BITS))
        })
        .collect();
    let h = poseidon2::hash(poseidon2::domain::DKIM_KEY_HASH, &merged);
    Ok(format!("0x{}", hex::encode(h.into_bigint().to_bytes_be())))
}

/// Poseidon2 over BLS12-381 Fr, Nihilium suite `NIH-BLS12381-BANDERSNATCH-P2T3-v1` (id 1).
///
/// - Permutation: HorizenLabs reference instance, t = 3, d = 5, R_F = 8, R_P = 56. Constants are
///   read from the vendored upstream file (params/horizenlabs-055bde3f, pinned by sha256).
/// - Sponge `p2-sponge-v1`: state [0, 0, SUITE_ID*2^128 + domain*2^64 + n], absorb two inputs per
///   permutation by addition into s0/s1, output s0.
///
/// Mirrors nihilium-core `crypto-rs/src/poseidon2.rs` and nihilium-zk-email `zk/prover/src/poseidon2.rs`.
pub mod poseidon2 {
    use super::*;

    pub const SUITE_ID: u64 = 1;
    pub const T: usize = 3;
    pub const ROUNDS_F: usize = 8;
    pub const ROUNDS_P: usize = 56;

    /// Sponge domains of the email circuits (they continue nihilium-core params/domains.toml).
    pub mod domain {
        pub const DKIM_KEY_HASH: u64 = 12;
        pub const EMAIL_ADDRESS_HASH: u64 = 13;
    }

    const INSTANCE_FILE: &str = include_str!("../params/horizenlabs-055bde3f/poseidon2_instance_bls12.rs");
    const INSTANCE_SHA256: &str = "648d7fbc7be21aac9fae3e30e79f547081daefbe1cd93930713ee31ea90adfcb";

    struct Params {
        rc: Vec<[Fr; T]>,
        diag_m_1: [Fr; T],
    }

    fn hex_block(name: &str) -> Vec<Fr> {
        let start = INSTANCE_FILE
            .find(&format!("pub static ref {name}:"))
            .expect("constant block missing from the Poseidon2 instance file");
        let body = &INSTANCE_FILE[start..];
        let body = &body[..body.find("];").expect("unterminated constant block")];
        body.split("from_hex(\"0x")
            .skip(1)
            .map(|s| {
                let bytes = hex::decode(&s[..s.find('"').expect("unterminated hex")]).expect("bad hex");
                let x = Fr::from_be_bytes_mod_order(&bytes);
                assert_eq!(x.into_bigint().to_bytes_be(), bytes, "non-canonical constant");
                x
            })
            .collect()
    }

    fn params() -> &'static Params {
        static P: OnceLock<Params> = OnceLock::new();
        P.get_or_init(|| {
            let digest = hex::encode(Sha256::digest(INSTANCE_FILE.as_bytes()));
            assert_eq!(digest, INSTANCE_SHA256, "Poseidon2 instance file does not match its pinned sha256");
            let flat = hex_block("RC3");
            assert_eq!(flat.len(), (ROUNDS_F + ROUNDS_P) * T);
            let d = hex_block("MAT_DIAG3_M_1");
            assert_eq!(d.len(), T);
            Params {
                rc: flat.chunks(T).map(|c| [c[0], c[1], c[2]]).collect(),
                diag_m_1: [d[0], d[1], d[2]],
            }
        })
    }

    fn sbox(x: Fr) -> Fr {
        let x2 = x * x;
        x2 * x2 * x
    }

    fn external(s: &mut [Fr; T]) {
        let sum = s[0] + s[1] + s[2];
        for x in s.iter_mut() {
            *x += sum;
        }
    }

    pub fn permute(s: &mut [Fr; T]) {
        let p = params();
        let half = ROUNDS_F / 2;
        external(s);
        for (r, row) in p.rc.iter().enumerate() {
            if r < half || r >= half + ROUNDS_P {
                for (x, c) in s.iter_mut().zip(row) {
                    *x = sbox(*x + c);
                }
                external(s);
            } else {
                s[0] = sbox(s[0] + row[0]);
                let sum = s[0] + s[1] + s[2];
                for (x, d) in s.iter_mut().zip(&p.diag_m_1) {
                    *x = *x * d + sum;
                }
            }
        }
    }

    pub fn sponge_iv(domain: u64, n: usize) -> Fr {
        let two64 = Fr::from(u64::MAX) + Fr::from(1u64);
        Fr::from(SUITE_ID) * two64 * two64 + Fr::from(domain) * two64 + Fr::from(n as u64)
    }

    /// `p2-sponge-v1` over non-empty `inputs`.
    pub fn hash(domain: u64, inputs: &[Fr]) -> Fr {
        assert!(!inputs.is_empty());
        let mut s = [Fr::zero(), Fr::zero(), sponge_iv(domain, inputs.len())];
        for block in inputs.chunks(2) {
            s[0] += block[0];
            if let Some(x1) = block.get(1) {
                s[1] += x1;
            }
            permute(&mut s);
        }
        s[0]
    }
}

// In the following, we register a custom getrandom implementation because
// otherwise getrandom (which is a dependency of k256) fails to compile.
// This is necessary because getrandom by default fails to compile for the
// wasm32-unknown-unknown target (which is required for deploying a canister).
// Our custom implementation always fails, which is sufficient here because
// we only use the k256 crate for verifying secp256k1 signatures, and such
// signature verification does not require any randomness.
getrandom::register_custom_getrandom!(always_fail);
pub fn always_fail(_buf: &mut [u8]) -> Result<(), getrandom::Error> {
    Err(getrandom::Error::UNSUPPORTED)
}

ic_cdk::export_candid!();

#[cfg(test)]
mod test {
    use super::*;
    use candid::{decode_one, encode_one, Principal};
    use pocket_ic::{PocketIc, WasmResult};

    // Golden key hashes shared with nihilium-zk-email (zk/prover statement::tests::key_hash_golden_vectors)
    // and its docker/oracle/entrypoint.sh self-test. 2048-bit Gmail key:
    const PUBLIC_KEY: &'static str = "0xcc3591a7c80db8bcf15646723551df959b3653a698841a82c1eb5cee290ec4aea34f8d9a558e69f9e1ff21c860ac630947467578ec6e2714029d5758b6149264aa3838fc7688afd3580b0326d0c3dc2ea784ac25ceaea697985212119a4530ed3c72f841db0464c64e9a4b99ee0741a33eac92dad2e64ba838500c1467f37b822e15452ef375a2a1175bcea3ca5927b15109ac6f24389977ca8fe8638b4789a1147428b740abac88195a77ebd1fba2524bdeb7ad1d23678fae034032fa822c175c9520b37f9e911c2b7bdab8eabc5aba1a09c51e0ba461c60c2a850f31c49d685aef58d88f3042b2194abacb468ca3ad845438c27aa96eff9127c517551609b7";
    const PUBLIC_KEY_HASH: &'static str =
        "0x5b2178024666ed96a733284c7412a48ceae681e5184023e3b97c8682cb2561c8";

    // 1024-bit key (copyrightdelta.com / DKIM_test.eml).
    const PUBLIC_KEY_1024: &'static str = "0xb5ca89a43ba1219e99431159ac1505cd1efac902cb40edef5c11c811888e75402f511a6b4bdb80096a07a1a14b46d16fd9658c667d1a2ecff6e7158a609be306b7c8e096c2325689c25f756e288087213106234a7e6a9f3f67bff07f1edcd26901e5d4943ade27d088bac690643e154d50bed4bd6fffcd17b0ff83a43409da07";
    const PUBLIC_KEY_HASH_1024: &'static str =
        "0x0e53ca448af47c194f65050cc2dcc2adbd2b4a0b42123faa712ef14ee9f34394";

    fn fr(s: &str) -> Fr {
        let n = match s.strip_prefix("0x") {
            Some(h) => BigUint::parse_bytes(h.as_bytes(), 16).unwrap(),
            None => BigUint::parse_bytes(s.as_bytes(), 10).unwrap(),
        };
        Fr::from(n)
    }

    fn json(rel: &str) -> serde_json::Value {
        let path = format!("{}/params/{rel}", env!("CARGO_MANIFEST_DIR"));
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    #[test]
    fn horizenlabs_kat_t3() {
        let kat = json("horizenlabs-055bde3f/kat.json");
        let mut s = [Fr::from(0u64), Fr::from(1u64), Fr::from(2u64)];
        poseidon2::permute(&mut s);
        let want: Vec<Fr> = kat["t3"].as_array().unwrap().iter().map(|v| fr(v.as_str().unwrap())).collect();
        assert_eq!(s.to_vec(), want);
    }

    #[test]
    fn matches_nihilium_core_vectors() {
        let v = json("nihilium-core-vectors.json");
        for case in v["permutation_t3"].as_array().unwrap() {
            let i: Vec<Fr> = case["input"].as_array().unwrap().iter().map(|x| fr(x.as_str().unwrap())).collect();
            let mut s = [i[0], i[1], i[2]];
            poseidon2::permute(&mut s);
            let o: Vec<Fr> = case["output"].as_array().unwrap().iter().map(|x| fr(x.as_str().unwrap())).collect();
            assert_eq!(s.to_vec(), o);
        }
        for case in v["sponge"].as_array().unwrap() {
            let i: Vec<Fr> = case["inputs"].as_array().unwrap().iter().map(|x| fr(x.as_str().unwrap())).collect();
            let got = poseidon2::hash(case["domain"].as_u64().unwrap(), &i);
            assert_eq!(got, fr(case["output"].as_str().unwrap()));
        }
    }

    #[test]
    fn rejects_bad_keys() {
        assert!(_public_key_hash("0x00".to_string()).is_err());
        assert!(_public_key_hash("abcd".to_string()).is_err());
        let too_big = format!("0x01{}", "00".repeat(256));
        assert!(_public_key_hash(too_big).is_err());
    }

    #[test]
    fn test_poseidon_pure() {
        assert_eq!(
            _public_key_hash(PUBLIC_KEY.to_string()).unwrap(),
            PUBLIC_KEY_HASH.to_string()
        );
    }

    #[test]
    fn test_poseidon_1024() {
        assert_eq!(
            _public_key_hash(PUBLIC_KEY_1024.to_string()).unwrap(),
            PUBLIC_KEY_HASH_1024.to_string()
        );
    }

    #[test]
    fn test_poseidon_canister() {
        let pic = PocketIc::new();
        // Create an empty canister as the anonymous principal and add cycles.
        let canister_id = pic.create_canister();
        pic.add_cycles(canister_id, 2_000_000_000_000);
        let wasm_bytes =
            include_bytes!("../../../target/wasm32-unknown-unknown/debug/poseidon.wasm").to_vec();
        pic.install_canister(canister_id, wasm_bytes, vec![], None);
        let reply = pic
            .update_call(
                canister_id,
                Principal::anonymous(),
                "public_key_hash",
                encode_one(PUBLIC_KEY.to_string()).unwrap(),
            )
            .unwrap();
        match reply {
            WasmResult::Reply(data) => {
                let res: Result<String, String> = decode_one(&data).unwrap();
                match res {
                    Ok(hash) => assert_eq!(hash, PUBLIC_KEY_HASH),
                    Err(msg) => panic!("Unexpected error {}", msg),
                }
            }
            WasmResult::Reject(msg) => panic!("Unexpected reject {}", msg),
        };
    }
}
