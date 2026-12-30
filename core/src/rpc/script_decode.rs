// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
use super::build::{hex_of, jhex, jstr, obj, push};
use super::json::JsonValue;
use crate::consensus::address::{
    hash160_to_bech32, hash160_to_p2pkh_address, hash160_to_p2sh_address, Network,
};
use crate::consensus::descriptors::{p2pk_address, pubkey_from_p2pk_script};

const OP_RETURN: u8 = 0x6a;

/// `OP_1..OP_16` and `OP_1NEGATE` are numbers).
fn opcode_name(op: u8) -> &'static str {
    match op {
        0x4f => "-1",
        0x51 => "1",
        0x52 => "2",
        0x53 => "3",
        0x54 => "4",
        0x55 => "5",
        0x56 => "6",
        0x57 => "7",
        0x58 => "8",
        0x59 => "9",
        0x5a => "10",
        0x5b => "11",
        0x5c => "12",
        0x5d => "13",
        0x5e => "14",
        0x5f => "15",
        0x60 => "16",
        0x61 => "OP_NOP",
        0x63 => "OP_IF",
        0x64 => "OP_NOTIF",
        0x67 => "OP_ELSE",
        0x68 => "OP_ENDIF",
        0x69 => "OP_VERIFY",
        0x6a => "OP_RETURN",
        0x6b => "OP_TOALTSTACK",
        0x6c => "OP_FROMALTSTACK",
        0x6d => "OP_2DROP",
        0x6e => "OP_2DUP",
        0x6f => "OP_3DUP",
        0x70 => "OP_2OVER",
        0x71 => "OP_2ROT",
        0x72 => "OP_2SWAP",
        0x73 => "OP_IFDUP",
        0x74 => "OP_DEPTH",
        0x75 => "OP_DROP",
        0x76 => "OP_DUP",
        0x77 => "OP_NIP",
        0x78 => "OP_OVER",
        0x79 => "OP_PICK",
        0x7a => "OP_ROLL",
        0x7b => "OP_ROT",
        0x7c => "OP_SWAP",
        0x7d => "OP_TUCK",
        0x82 => "OP_SIZE",
        0x87 => "OP_EQUAL",
        0x88 => "OP_EQUALVERIFY",
        0x8b => "OP_1ADD",
        0x8c => "OP_1SUB",
        0x8f => "OP_NEGATE",
        0x90 => "OP_ABS",
        0x91 => "OP_NOT",
        0x92 => "OP_0NOTEQUAL",
        0x93 => "OP_ADD",
        0x94 => "OP_SUB",
        0x9a => "OP_BOOLAND",
        0x9b => "OP_BOOLOR",
        0x9c => "OP_NUMEQUAL",
        0x9d => "OP_NUMEQUALVERIFY",
        0x9e => "OP_NUMNOTEQUAL",
        0x9f => "OP_LESSTHAN",
        0xa0 => "OP_GREATERTHAN",
        0xa1 => "OP_LESSTHANOREQUAL",
        0xa2 => "OP_GREATERTHANOREQUAL",
        0xa3 => "OP_MIN",
        0xa4 => "OP_MAX",
        0xa5 => "OP_WITHIN",
        0xa6 => "OP_RIPEMD160",
        0xa7 => "OP_SHA1",
        0xa8 => "OP_SHA256",
        0xa9 => "OP_HASH160",
        0xaa => "OP_HASH256",
        0xab => "OP_CODESEPARATOR",
        0xac => "OP_CHECKSIG",
        0xad => "OP_CHECKSIGVERIFY",
        0xae => "OP_CHECKMULTISIG",
        0xaf => "OP_CHECKMULTISIGVERIFY",
        0xb1 => "OP_CHECKLOCKTIMEVERIFY",
        0xb2 => "OP_CHECKSEQUENCEVERIFY",
        _ => "OP_UNKNOWN",
    }
}

/// `script_to_asm`: opcodes by name, small integers as numbers, every data push as hex; a push that runs past the end of the
/// script ends the text with `[error]`.
#[must_use]
pub fn script_to_asm(script: &[u8]) -> String {
    let n = script.len();
    let mut out: Vec<String> = Vec::new();
    let mut i = 0_usize;
    while i < n {
        let op = script[i];
        i += 1;
        if op == 0x00 {
            out.push("0".to_string());
            continue;
        }
        if op <= 0x4e {
            let size: usize;
            if op <= 0x4b {
                size = usize::from(op);
            } else if op == 0x4c {
                if i + 1 > n {
                    out.push("[error]".to_string());
                    break;
                }
                size = usize::from(script[i]);
                i += 1;
            } else if op == 0x4d {
                if i + 2 > n {
                    out.push("[error]".to_string());
                    break;
                }
                size = usize::from(u16::from_le_bytes([script[i], script[i + 1]]));
                i += 2;
            } else {
                if i + 4 > n {
                    out.push("[error]".to_string());
                    break;
                }
                size = u32::from_le_bytes([script[i], script[i + 1], script[i + 2], script[i + 3]])
                    as usize;
                i += 4;
            }
            if i + size > n {
                out.push("[error]".to_string());
                break;
            }
            out.push(hex_of(&script[i..i + size]));
            i += size;
            continue;
        }
        out.push(opcode_name(op).to_string());
    }
    out.join(" ")
}

/// `script_type`: the Bitcoin Core `type` name of a scriptPubKey.
#[must_use]
pub fn script_type(s: &[u8]) -> &'static str {
    let n = s.len();
    if n == 25 && s[0] == 0x76 && s[1] == 0xa9 && s[2] == 0x14 && s[23] == 0x88 && s[24] == 0xac {
        return "pubkeyhash";
    }
    if n == 23 && s[0] == 0xa9 && s[1] == 0x14 && s[22] == 0x87 {
        return "scripthash";
    }
    if n == 22 && s[0] == 0x00 && s[1] == 0x14 {
        return "witness_v0_keyhash";
    }
    if n == 34 && s[0] == 0x00 && s[1] == 0x20 {
        return "witness_v0_scripthash";
    }
    if (n == 35 && s[0] == 0x21 && s[n - 1] == 0xac)
        || (n == 67 && s[0] == 0x41 && s[n - 1] == 0xac)
    {
        return "pubkey";
    }
    if n >= 1 && s[0] == OP_RETURN {
        return "nulldata";
    }
    "nonstandard"
}

#[must_use]
pub fn extract_address_from_script(s: &[u8]) -> Option<String> {
    if s.is_empty() {
        return None;
    }
    if s.len() == 25 && s[0] == 0x76 && s[1] == 0xa9 && s[2] == 0x14 {
        return Some(hash160_to_p2pkh_address(&s[3..23], &Network::MAINNET));
    }
    if s.len() == 23 && s[0] == 0xa9 && s[1] == 0x14 && s[22] == 0x87 {
        return Some(hash160_to_p2sh_address(&s[2..22], &Network::MAINNET));
    }
    if s.len() == 22 && s[0] == 0x00 && s[1] == 0x14 {
        return hash160_to_bech32(&s[2..22], Network::MAINNET.hrp, 0).ok();
    }
    pubkey_from_p2pk_script(s).map(|k| p2pk_address(&k))
}

/// `script_address`: P2PKH, P2SH and P2WPKH as everywhere else, P2WSH with its own bech32 address, nothing for a bare P2PK.
#[must_use]
pub fn script_address(s: &[u8]) -> Option<String> {
    match script_type(s) {
        "pubkeyhash" | "scripthash" | "witness_v0_keyhash" => extract_address_from_script(s),
        "witness_v0_scripthash" => hash160_to_bech32(&s[2..], Network::MAINNET.hrp, 0).ok(),
        _ => None,
    }
}

/// `legacy_address`: what the `redeem_address` / `refund_address` fields of a C4 condition have always shown.
#[must_use]
pub fn legacy_address(s: &[u8]) -> Option<String> {
    extract_address_from_script(s).or_else(|| script_address(s))
}

/// `describe_script`: `{asm, hex, type, address?}`.
#[must_use]
pub fn describe_script(s: &[u8]) -> JsonValue {
    let mut info = obj(vec![
        ("asm", jstr(&script_to_asm(s))),
        ("hex", jhex(s)),
        ("type", jstr(script_type(s))),
    ]);
    if let Some(a) = script_address(s) {
        if !a.is_empty() {
            push(&mut info, "address", jstr(&a));
        }
    }
    info
}

/// `describe_script_sig`: `{asm, hex}`.
#[must_use]
pub fn describe_script_sig(s: &[u8]) -> JsonValue {
    obj(vec![("asm", jstr(&script_to_asm(s))), ("hex", jhex(s))])
}

/// `unlock_layout`: where the preimage must sit when the script is spent; `None` for scripts nothing can spend.
#[must_use]
pub fn unlock_layout(s: &[u8]) -> Option<&'static str> {
    match script_type(s) {
        "pubkeyhash" | "pubkey" => Some("last push in scriptSig"),
        "scripthash" => Some(
            "second-to-last push in scriptSig (classic P2SH: right before the redeem script); \
             P2SH-P2WSH: second-to-last item of the witness (right before the witness script); \
             P2SH-P2WPKH: last item of the witness",
        ),
        "witness_v0_keyhash" => Some("last item of the witness"),
        "witness_v0_scripthash" => Some("second-to-last item of the witness"),
        _ => None,
    }
}
