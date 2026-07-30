use ff::PrimeField;
use hex;
use num_bigint::BigUint;
use num_traits::{One, ToPrimitive, Zero};
use poseidon_rs::*;

// Charged cycle for Poseidon hash operations
pub const CHARGED_CYCLE: u128 = 82_729_436;

/// Computes the hash of the given public key.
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

pub(crate) fn _public_key_hash(public_key_hex: String) -> Result<String, String> {
    // Decode the big-endian RSA modulus (dns_client sends "0x" + hex of n.to_bytes_be()).
    let modulus_be = hex::decode(&public_key_hex[2..]).map_err(|e| e.to_string())?;
    let n = BigUint::from_bytes_be(&modulus_be);
    if n.is_zero() {
        return Err("public key modulus is zero".to_string());
    }

    // Nominal key size (1024 or 2048). RSA moduli have their top bit set, so round the true bit
    // length up to the key size — this is the `modulusLength` the TS pipeline feeds to
    // `bnToRedcLimbStrArray`, and it must match for the redc (and hence the hash) to agree.
    let bits = n.bits();
    let num_bits: u64 = if bits <= 1024 {
        1024
    } else if bits <= 2048 {
        2048
    } else {
        return Err(format!("unsupported key size: {} bits", bits));
    };

    // H(modulus): zkemail v2.0.0 `poseidon_large` over 18 x 120-bit limbs (1024 keys zero-padded).
    let modulus_hash = poseidon_large(&n)?;

    // Barrett reduction parameter, identical to noir-bignum / bnToRedcLimbStrArray:
    //   redc = floor(2^(2 * num_bits + 4) / n)   (overflowBits = 4)
    let redc = (BigUint::one() << ((2 * num_bits + 4) as usize)) / &n;
    let redc_hash = poseidon_large(&redc)?;

    // v2.0.0 `RSAPubkey::hash()` binds BOTH modulus and redc (Veridise fix); we combine the
    // [H(modulus), H(redc)] pair with hash_2 so the registry stays a single field, matching the
    // circuit's `poseidon::bn254::hash_2(pubkey.hash())`.
    let field = poseidon_fields(&[modulus_hash, redc_hash]).map_err(|e| e.to_string())?;

    // Convert the hash result into a "0x"-prefixed hexadecimal string.
    Ok(format!("{:?}", field))
}

/// zkemail v2.0.0 `poseidon_large`: hash a value as 18 x 120-bit little-endian limbs (zero-padded
/// from 9 for 1024-bit inputs) -> 17 x 121-bit limbs -> fold to 9 -> Poseidon (hash_9). A faithful
/// port of `lib/src/hash.nr`, working on limbs (not raw bytes) so redc's ~2052-bit value fits.
fn poseidon_large(value: &BigUint) -> Result<Fr, String> {
    // Decompose into 18 little-endian 120-bit limbs.
    let mask120: BigUint = (BigUint::one() << 120usize) - BigUint::one();
    let mut limbs = [0u128; 18];
    let mut cur = value.clone();
    for limb in limbs.iter_mut() {
        *limb = (&cur & &mask120)
            .to_u128()
            .ok_or_else(|| "limb exceeds 120 bits".to_string())?;
        cur >>= 120usize;
    }
    if !cur.is_zero() {
        return Err("value exceeds 2048-bit (18 x 120) limb width".to_string());
    }

    // limbs120x18 -> limbs121x17 (each result < 2^121, so it fits in u128).
    let mut words = [0u128; 17];
    for j in 0..17usize {
        let a0 = limbs[j];
        let a1 = if j + 1 < 18 { limbs[j + 1] } else { 0 };
        let lower = a0 >> j; // a0 / 2^j
        let high_mask = (1u128 << (1 + j)) - 1; // 2^(1+j) - 1
        let take = a1 & high_mask;
        let high = take << (120 - j); // * 2^(120 - j)
        words[j] = lower + high;
    }

    // Fold 2 words per field with base 2^121, then Poseidon over the 9 field inputs.
    let base121 = Fr::from_u128(1u128 << 121);
    let mut fields = Vec::with_capacity(9);
    for pair in words.chunks(2) {
        let mut input = Fr::zero();
        let mut coeff = Fr::one();
        for w in pair {
            input += coeff * Fr::from_u128(*w);
            coeff *= base121;
        }
        fields.push(input);
    }
    poseidon_fields(&fields).map_err(|e| e.to_string())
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

    // 2048-bit key + v2.0.0 hash, cross-validated against the Noir circuit and TS pipeline
    // (`.hashgate.mts`): circuit `hash_2(pubkey.hash())` == TS `poseidon2([H(mod), H(redc)])`.
    const PUBLIC_KEY: &'static str = "0xcc3591a7c80db8bcf15646723551df959b3653a698841a82c1eb5cee290ec4aea34f8d9a558e69f9e1ff21c860ac630947467578ec6e2714029d5758b6149264aa3838fc7688afd3580b0326d0c3dc2ea784ac25ceaea697985212119a4530ed3c72f841db0464c64e9a4b99ee0741a33eac92dad2e64ba838500c1467f37b822e15452ef375a2a1175bcea3ca5927b15109ac6f24389977ca8fe8638b4789a1147428b740abac88195a77ebd1fba2524bdeb7ad1d23678fae034032fa822c175c9520b37f9e911c2b7bdab8eabc5aba1a09c51e0ba461c60c2a850f31c49d685aef58d88f3042b2194abacb468ca3ad845438c27aa96eff9127c517551609b7";
    const PUBLIC_KEY_HASH: &'static str =
        "0x0de79de06bbe5d43d84e720c5cf4aa951fbe31d9b2b7dc59a41ebd48e79c82f8";

    // 1024-bit key (copyrightdelta.com / DKIM_test.eml), same cross-validation.
    const PUBLIC_KEY_1024: &'static str = "0xb5ca89a43ba1219e99431159ac1505cd1efac902cb40edef5c11c811888e75402f511a6b4bdb80096a07a1a14b46d16fd9658c667d1a2ecff6e7158a609be306b7c8e096c2325689c25f756e288087213106234a7e6a9f3f67bff07f1edcd26901e5d4943ade27d088bac690643e154d50bed4bd6fffcd17b0ff83a43409da07";
    const PUBLIC_KEY_HASH_1024: &'static str =
        "0x27b43311c4d9788ae920c1c8840e3248915c4fe4a7f1773a10d420809ea79ddd";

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
