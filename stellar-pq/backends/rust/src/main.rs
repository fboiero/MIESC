//! Verification helper for three Rust ML-DSA crates, driven by cap87.backends.
//!
//! Usage: `cap87-rust-verify <rustcrypto|fips204|libcrux>`. Same line protocol
//! as backends/circl/main.go: `<level> <pk> <msg> <sig> <ctx>` in hex, "-" for
//! an empty string, one "1"/"0" answer per line.
//!
//! Signing: `sign <level> <seed|sk> <key> <msg> <ctx>` answers with the
//! deterministic signature in hex, or "ERR" when the library refuses.

use std::io::{BufRead, Write};

fn unhex(s: &str) -> Option<Vec<u8>> {
    if s == "-" {
        Some(Vec::new())
    } else {
        hex::decode(s).ok()
    }
}

macro_rules! rustcrypto {
    ($p:ty, $pk:expr, $msg:expr, $sig:expr, $ctx:expr) => {{
        use ml_dsa::{EncodedSignature, EncodedVerifyingKey, Signature, VerifyingKey};
        let (Ok(pk), Ok(sig)) = (
            EncodedVerifyingKey::<$p>::try_from($pk),
            EncodedSignature::<$p>::try_from($sig),
        ) else {
            return false;
        };
        let vk = VerifyingKey::<$p>::decode(&pk);
        match Signature::<$p>::decode(&sig) {
            Some(s) => vk.verify_with_context($msg, $ctx, &s),
            None => false,
        }
    }};
}

fn rustcrypto(level: &str, pk: &[u8], msg: &[u8], sig: &[u8], ctx: &[u8]) -> bool {
    match level {
        "44" => rustcrypto!(ml_dsa::MlDsa44, pk, msg, sig, ctx),
        "65" => rustcrypto!(ml_dsa::MlDsa65, pk, msg, sig, ctx),
        "87" => rustcrypto!(ml_dsa::MlDsa87, pk, msg, sig, ctx),
        _ => false,
    }
}

macro_rules! fips204 {
    ($m:ident, $pk:expr, $msg:expr, $sig:expr, $ctx:expr) => {{
        use fips204::traits::{SerDes, Verifier};
        let (Ok(pk), Ok(sig)) = (
            <[u8; fips204::$m::PK_LEN]>::try_from($pk),
            <[u8; fips204::$m::SIG_LEN]>::try_from($sig),
        ) else {
            return false;
        };
        match fips204::$m::PublicKey::try_from_bytes(pk) {
            Ok(k) => k.verify($msg, &sig, $ctx),
            Err(_) => false,
        }
    }};
}

fn fips204(level: &str, pk: &[u8], msg: &[u8], sig: &[u8], ctx: &[u8]) -> bool {
    match level {
        "44" => fips204!(ml_dsa_44, pk, msg, sig, ctx),
        "65" => fips204!(ml_dsa_65, pk, msg, sig, ctx),
        "87" => fips204!(ml_dsa_87, pk, msg, sig, ctx),
        _ => false,
    }
}

macro_rules! libcrux {
    ($m:ident, $vk:ident, $s:ident, $pk:expr, $msg:expr, $sig:expr, $ctx:expr) => {{
        use libcrux_ml_dsa::$m::{$s, $vk};
        let (Ok(pk), Ok(sig)) = ($pk.try_into(), $sig.try_into()) else {
            return false;
        };
        libcrux_ml_dsa::$m::verify(&$vk::new(pk), $msg, $ctx, &$s::new(sig)).is_ok()
    }};
}

fn libcrux(level: &str, pk: &[u8], msg: &[u8], sig: &[u8], ctx: &[u8]) -> bool {
    match level {
        "44" => libcrux!(ml_dsa_44, MLDSA44VerificationKey, MLDSA44Signature, pk, msg, sig, ctx),
        "65" => libcrux!(ml_dsa_65, MLDSA65VerificationKey, MLDSA65Signature, pk, msg, sig, ctx),
        "87" => libcrux!(ml_dsa_87, MLDSA87VerificationKey, MLDSA87Signature, pk, msg, sig, ctx),
        _ => false,
    }
}

#[allow(deprecated)] // from_expanded: the vectors carry expanded keys on purpose
fn rustcrypto_sign(level: &str, kind: &str, key: &[u8], msg: &[u8], ctx: &[u8]) -> Option<Vec<u8>> {
    macro_rules! go {
        ($p:ty) => {{
            use ml_dsa::{ExpandedSigningKey, ExpandedSigningKeyBytes, Seed};
            let sk = if kind == "seed" {
                ExpandedSigningKey::<$p>::from_seed(&Seed::try_from(key).ok()?)
            } else {
                ExpandedSigningKey::<$p>::from_expanded(
                    &ExpandedSigningKeyBytes::<$p>::try_from(key).ok()?,
                )
            };
            Some(sk.sign_deterministic(msg, ctx).ok()?.encode().to_vec())
        }};
    }
    match level {
        "44" => go!(ml_dsa::MlDsa44),
        "65" => go!(ml_dsa::MlDsa65),
        "87" => go!(ml_dsa::MlDsa87),
        _ => None,
    }
}

fn fips204_sign(level: &str, kind: &str, key: &[u8], msg: &[u8], ctx: &[u8]) -> Option<Vec<u8>> {
    macro_rules! go {
        ($m:ident) => {{
            use fips204::traits::{KeyGen, SerDes, Signer};
            let sk = if kind == "seed" {
                fips204::$m::KG::keygen_from_seed(&<[u8; 32]>::try_from(key).ok()?).1
            } else {
                fips204::$m::PrivateKey::try_from_bytes(
                    <[u8; fips204::$m::SK_LEN]>::try_from(key).ok()?,
                )
                .ok()?
            };
            Some(sk.try_sign_with_seed(&[0u8; 32], msg, ctx).ok()?.to_vec())
        }};
    }
    match level {
        "44" => go!(ml_dsa_44),
        "65" => go!(ml_dsa_65),
        "87" => go!(ml_dsa_87),
        _ => None,
    }
}

fn libcrux_sign(level: &str, kind: &str, key: &[u8], msg: &[u8], ctx: &[u8]) -> Option<Vec<u8>> {
    macro_rules! go {
        ($m:ident, $sk:ident) => {{
            use libcrux_ml_dsa::$m::{generate_key_pair, sign, $sk};
            let sk = if kind == "seed" {
                generate_key_pair(<[u8; 32]>::try_from(key).ok()?).signing_key
            } else {
                $sk::new(key.try_into().ok()?)
            };
            Some(sign(&sk, msg, ctx, [0u8; 32]).ok()?.as_ref().to_vec())
        }};
    }
    match level {
        "44" => go!(ml_dsa_44, MLDSA44SigningKey),
        "65" => go!(ml_dsa_65, MLDSA65SigningKey),
        "87" => go!(ml_dsa_87, MLDSA87SigningKey),
        _ => None,
    }
}

fn main() {
    let lib = std::env::args().nth(1).unwrap_or_default();
    let f: fn(&str, &[u8], &[u8], &[u8], &[u8]) -> bool = match lib.as_str() {
        "rustcrypto" => rustcrypto,
        "fips204" => fips204,
        "libcrux" => libcrux,
        _ => {
            eprintln!("usage: cap87-rust-verify <rustcrypto|fips204|libcrux>");
            std::process::exit(2);
        }
    };
    let s: fn(&str, &str, &[u8], &[u8], &[u8]) -> Option<Vec<u8>> = match lib.as_str() {
        "rustcrypto" => rustcrypto_sign,
        "fips204" => fips204_sign,
        _ => libcrux_sign,
    };
    let stdin = std::io::stdin();
    let mut out = std::io::stdout().lock();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        let p: Vec<&str> = line.trim().split(' ').collect();
        if p.len() == 6 && p[0] == "sign" {
            let mut answer = "ERR".to_string();
            if let (Some(key), Some(msg), Some(ctx)) = (unhex(p[3]), unhex(p[4]), unhex(p[5])) {
                let (level, kind) = (p[1].to_string(), p[2].to_string());
                if let Ok(Some(sig)) =
                    std::panic::catch_unwind(|| s(&level, &kind, &key, &msg, &ctx))
                {
                    answer = hex::encode(sig);
                }
            }
            let _ = writeln!(out, "{answer}");
            let _ = out.flush();
            continue;
        }
        let mut ok = false;
        if p.len() == 5 {
            if let (Some(pk), Some(msg), Some(sig), Some(ctx)) =
                (unhex(p[1]), unhex(p[2]), unhex(p[3]), unhex(p[4]))
            {
                let level = p[0].to_string();
                ok = std::panic::catch_unwind(|| f(&level, &pk, &msg, &sig, &ctx)).unwrap_or(false);
            }
        }
        let _ = writeln!(out, "{}", if ok { "1" } else { "0" });
        let _ = out.flush();
    }
}
