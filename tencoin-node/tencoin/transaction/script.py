"""
Script parsing and verification for P2PKH, P2SH, P2WPKH, P2WSH and P2PK
"""

import hashlib
import struct
from typing import List, Optional, Tuple
from ..utils.constants import (
    OP_0, OP_PUSHDATA1, OP_PUSHDATA2, OP_PUSHDATA4,
    OP_1, OP_16, OP_DUP, OP_HASH160, OP_EQUAL, 
    OP_EQUALVERIFY, OP_CHECKSIG, OP_CHECKMULTISIG,
    COND_FLAG_HASHLOCK, COND_FLAG_TIMELOCK_HASHLOCK,
)

# Outputs whose spend must carry a preimage as the last element of the unlocking data
HASHLOCK_FLAGS = (COND_FLAG_HASHLOCK, COND_FLAG_TIMELOCK_HASHLOCK)
from ..utils.addresses import hash160_to_p2pkh_address, hash160_to_p2sh_address, hash160_to_bech32_tc
from ..utils.crypto import hash160
from ..utils.descriptors import p2pk_address, p2pk_script, pubkey_from_p2pk_script
from .signature import get_tx_digest_for_signing, get_bip143_digest, verify_signature, decompress_pubkey


def parse_push_operations(script: bytes) -> List[bytes]:
    """
    Parse a script into pushed data chunks (simple push-only parser)
    """
    offset = 0
    items = []
    
    while offset < len(script):
        opcode = script[offset]
        offset += 1
        
        if opcode == OP_PUSHDATA1:
            if offset >= len(script):
                return items
            push_size = script[offset]
            offset += 1
        elif opcode == OP_PUSHDATA2:
            if offset + 1 >= len(script):
                return items
            push_size = struct.unpack_from("<H", script, offset)[0]
            offset += 2
        elif opcode == OP_PUSHDATA4:
            if offset + 3 >= len(script):
                return items
            push_size = struct.unpack_from("<I", script, offset)[0]
            offset += 4
        elif opcode <= 0x4b:  # Direct push
            push_size = opcode
        else:
            # Not a push operation, stop parsing
            return items
        
        if offset + push_size > len(script):
            return items
        
        data = script[offset:offset + push_size]
        offset += push_size
        items.append(data)
    
    return items


def candidate_pubkeys_from_txin(txin) -> List[Tuple[bytes, str]]:
    """
    Extract every plausible public-key candidate from a spent input's
    unlocking data, tagged with its source ('scriptSig' or 'witness').

    A candidate is only structurally plausible here (right length: 33 bytes
    compressed or 65 bytes uncompressed, first byte in {0x02,0x03,0x04}).
    Cryptographic proof that a candidate actually belongs to a given address
    happens separately, in the getpublickey RPC, by re-deriving
    hash160(pubkey) and comparing it against the address the caller asked
    about.
    """
    candidates: List[Tuple[bytes, str]] = []

    def _is_pubkey_shape(b: bytes) -> bool:
        if len(b) == 33 and b[0] in (0x02, 0x03):
            return True
        if len(b) == 65 and b[0] == 0x04:
            return True
        return False

    # SegWit: witness items are already split, no script parsing needed.
    # Typical shapes:
    #   P2WPKH:            [sig, pubkey]                 (+ preimage for C2/C3)
    #   P2WSH (P2PKH-in):  [empty, sig, pubkey, ..., witnessScript]
    if txin.witness:
        for item in txin.witness:
            if _is_pubkey_shape(item):
                candidates.append((item, 'witness'))

    # Legacy: parse scriptSig push items, same shape check.
    if txin.script_sig:
        try:
            items = parse_push_operations(txin.script_sig)
        except Exception:
            items = []
        for item in items:
            if _is_pubkey_shape(item):
                candidates.append((item, 'scriptSig'))

    return candidates


def extract_address_from_script(script_pubkey: bytes) -> Optional[str]:
    """
    Given a scriptPubKey (bytes), return the corresponding address string if recognized:
      - P2PKH -> base58 P2PKH
      - P2SH  -> base58 P2SH
      - P2WPKH -> bech32 'tc1...'
      - P2PK -> its descriptor  pk(<public_key_hex>)  (P2PK has no address of its own; it is NOT the
                P2PKH address of the same key, which is a different script)
    """
    try:
        if not script_pubkey:
            return None
        
        # P2PKH
        if (len(script_pubkey) == 25 and script_pubkey[0] == OP_DUP and 
            script_pubkey[1] == OP_HASH160 and script_pubkey[2] == 0x14):
            pubkey_hash = script_pubkey[3:23]
            return hash160_to_p2pkh_address(pubkey_hash)
        
        # P2SH
        if (len(script_pubkey) == 23 and script_pubkey[0] == OP_HASH160 and 
            script_pubkey[1] == 0x14 and script_pubkey[22] == OP_EQUAL):
            script_hash = script_pubkey[2:22]
            return hash160_to_p2sh_address(script_hash)
        
        # P2WPKH v0: OP_0 0x14 <20> (total len 22)
        if len(script_pubkey) == 22 and script_pubkey[0] == OP_0 and script_pubkey[1] == 0x14:
            pubkey_hash = script_pubkey[2:22]
            return hash160_to_bech32_tc(pubkey_hash, witver=0)
        
        # P2PK: <33-byte key 02/03 | 65-byte key 04> OP_CHECKSIG
        pubkey = pubkey_from_p2pk_script(script_pubkey)
        if pubkey is not None:
            return p2pk_address(pubkey)
        
        return None
    except Exception:
        return None


def verify_p2pkh_script(script_sig: bytes, script_pubkey: bytes, 
                        tx, input_index: int) -> bool:
    """Verify P2PKH script"""
    try:
        if len(script_pubkey) != 25:
            return False
        if (script_pubkey[0] != OP_DUP or script_pubkey[1] != OP_HASH160 or 
            script_pubkey[2] != 0x14):
            return False
        if script_pubkey[23] != OP_EQUALVERIFY or script_pubkey[24] != OP_CHECKSIG:
            return False
        
        pubkey_hash = script_pubkey[3:23]
        pushes = parse_push_operations(script_sig)
        
        if len(pushes) < 2:
            return False
        
        signature = pushes[0]
        pubkey = pushes[1]
        
        if hash160(pubkey) != pubkey_hash:
            return False
        
        sighash_type = signature[-1] if signature else 0
        signature_der = signature[:-1]
        tx_digest = get_tx_digest_for_signing(tx, input_index, script_pubkey, sighash_type)
        
        return verify_signature(signature_der, pubkey, tx_digest)
    
    except Exception:
        return False


def verify_p2sh_script(script_sig: bytes, script_pubkey: bytes,
                       tx, input_index: int,
                       witness: Optional[List[bytes]] = None, prev_value: int = 0,
                       is_hashlock: bool = False) -> bool:
    """
    Verify P2SH script (including BIP-49 P2WPKH-wrapped-in-P2SH).

    is_hashlock=True means the output being spent is a HASHLOCK (C2/C3) output, so the
    unlocking data carries a preimage that is NOT a signature:
      * nested SegWit (BIP-49): scriptSig = push(0014<pkh>) exactly as without a hash lock,
        witness = [sig, pubkey, preimage] -- the flag goes on to verify_p2wpkh_script;
      * nested P2WSH (BIP-141): scriptSig = push(0020<sha256(ws)>), witness =
        [... sigs ..., preimage, witnessScript] -- the flag goes on to verify_p2wsh_script;
      * classic P2SH: scriptSig = [sig..., preimage, redeemScript] -- the preimage is taken
        off the stack before the signatures are checked.
    The preimage itself is checked against the stored secret_hash by validate_hashlock_spend.
    """
    try:
        if len(script_pubkey) != 23:
            return False
        if script_pubkey[0] != OP_HASH160 or script_pubkey[1] != 0x14 or script_pubkey[22] != OP_EQUAL:
            return False
        
        redeem_script_hash = script_pubkey[2:22]
        pushes = parse_push_operations(script_sig)
        
        if not pushes:
            return False
        
        redeem_script = pushes[-1]
        
        if hash160(redeem_script) != redeem_script_hash:
            return False

        # BIP-49: P2WPKH wrapped in P2SH -- redeemScript = OP_0 <0x14> <20-byte-hash160(pubkey)>.
        # The actual signature lives in the witness, not script_sig; script_sig
        # only carries the redeem-script push (already verified above).
        # Checked BEFORE the multisig test below: the last byte of a 22-byte redeem script is
        # part of a hash and may happen to be 0xAE (== OP_CHECKMULTISIG).
        if len(redeem_script) == 22 and redeem_script[0] == OP_0 and redeem_script[1] == 0x14:
            if not witness:
                return False
            return verify_p2wpkh_script(witness, redeem_script, tx, input_index, prev_value,
                                        is_hashlock=is_hashlock)

        # BIP-141: P2WSH wrapped in P2SH -- redeemScript = OP_0 <0x20> <32-byte-sha256(witnessScript)>.
        # Hash lock: witness = [... sigs ..., preimage, witnessScript] -- the preimage is the item right
        # before the witnessScript (exactly as for native P2WSH), the scriptSig stays push(0020<program>).
        # For a hash-locked spend the scriptSig must be that single push and nothing else, so the node
        # (_find_hashlock_preimage, which tests the same shape) and this verifier always agree on where the
        # preimage is.
        if len(redeem_script) == 34 and redeem_script[0] == OP_0 and redeem_script[1] == 0x20:
            if not witness:
                return False
            if is_hashlock and len(pushes) != 1:
                return False
            return verify_p2wsh_script(witness, redeem_script, tx, input_index, prev_value,
                                       is_hashlock=is_hashlock)

        sig_stack = pushes[:-1]

        # Classic P2SH + HASHLOCK: scriptSig = [sig..., preimage, redeemScript].
        # Remove the preimage (the push just before the redeem script) so it is not
        # mistaken for a signature; validate_hashlock_spend() checks its value.
        if is_hashlock:
            if len(sig_stack) < 1:
                return False
            sig_stack = sig_stack[:-1]
        
        # m-of-n multisig redeem script
        if len(redeem_script) >= 1 and redeem_script[-1] == OP_CHECKMULTISIG:
            return verify_multisig_script(sig_stack, redeem_script, tx, input_index)

        # P2PKH inside P2SH
        if (len(redeem_script) == 25 and
            redeem_script[0] == OP_DUP and
            redeem_script[1] == OP_HASH160 and
            redeem_script[2] == 0x14 and
            redeem_script[23] == OP_EQUALVERIFY and
            redeem_script[24] == OP_CHECKSIG):
            
            if len(sig_stack) < 2:
                return False
            
            signature = sig_stack[0]
            pubkey = sig_stack[1]
            pubkey_hash_in_script = redeem_script[3:23]
            
            if hash160(pubkey) != pubkey_hash_in_script:
                return False
            
            sighash_type = signature[-1] if signature else 0
            signature_der = signature[:-1]
            tx_digest = get_tx_digest_for_signing(tx, input_index, redeem_script, sighash_type)
            
            return verify_signature(signature_der, pubkey, tx_digest)
        
        return False
    
    except Exception:
        return False


def verify_multisig_script(stack: List[bytes], redeem_script: bytes, tx, input_index: int,
                           use_bip143: bool = False, prev_value: int = 0) -> bool:
    """
    Verify a multisig script (m-of-n).
    Works for both legacy P2SH and segwit P2WSH (BIP-143 digest).
    use_bip143=True  -> segwit digest (P2WSH witness multisig)
    use_bip143=False -> legacy digest (P2SH multisig)
    """
    try:
        offset = 0
        if offset >= len(redeem_script):
            return False
        first_opcode = redeem_script[offset]
        if first_opcode < OP_1 or first_opcode > OP_16:
            return False
        m = first_opcode - OP_1 + 1
        offset += 1
        pubkeys = []
        while offset < len(redeem_script):
            opcode = redeem_script[offset]
            if OP_1 <= opcode <= OP_16:
                break
            offset += 1
            if opcode <= 0x4b:
                push_size = opcode
            elif opcode == OP_PUSHDATA1:
                if offset >= len(redeem_script):
                    return False
                push_size = redeem_script[offset]
                offset += 1
            elif opcode == OP_PUSHDATA2:
                if offset + 1 >= len(redeem_script):
                    return False
                push_size = struct.unpack_from("<H", redeem_script, offset)[0]
                offset += 2
            else:
                return False
            if offset + push_size > len(redeem_script):
                return False
            pubkey = redeem_script[offset:offset + push_size]
            offset += push_size
            pubkeys.append(pubkey)
        if offset >= len(redeem_script):
            return False
        n_opcode = redeem_script[offset]
        if n_opcode < OP_1 or n_opcode > OP_16:
            return False
        n = n_opcode - OP_1 + 1
        offset += 1
        if offset >= len(redeem_script) or redeem_script[offset] != OP_CHECKMULTISIG:
            return False
        if len(pubkeys) != n:
            return False
        if m > n:
            return False
        signatures = [item for item in stack if item != b'']
        if len(signatures) < m:
            return False
        # BIP-11 / BIP-147 compliant multisig verification: signatures MUST appear
        # in the same order as their corresponding pubkeys in the redeem script.
        # Each pubkey is consumed at most once, left-to-right.
        valid_sigs = 0
        pubkey_idx = 0
        for sig_loop_idx, sig in enumerate(signatures):
            if not sig:
                continue
            sighash_type = sig[-1] if len(sig) > 0 else 0x01
            signature_der = sig[:-1] if len(sig) > 0 else sig
            sig_matched = False
            while pubkey_idx < len(pubkeys):
                pubkey = pubkeys[pubkey_idx]
                pubkey_idx += 1
                if use_bip143:
                    tx_digest = get_bip143_digest(tx, input_index, redeem_script, prev_value, sighash_type)
                else:
                    tx_digest = get_tx_digest_for_signing(tx, input_index, redeem_script, sighash_type)
                if verify_signature(signature_der, pubkey, tx_digest):
                    valid_sigs += 1
                    sig_matched = True
                    break
                # This pubkey did not verify the sig; try next pubkey (order preserved)
            if not sig_matched:
                # Sig did not match any remaining pubkey -- BIP-11 order violation
                return False
            # Early-exit: not enough pubkeys left to satisfy remaining sigs
            remaining_sigs = len(signatures) - (sig_loop_idx + 1)
            remaining_pubkeys = len(pubkeys) - pubkey_idx
            if remaining_pubkeys < remaining_sigs:
                return False
        return valid_sigs >= m
    except Exception:
        return False


def verify_p2wsh_script(witness: List[bytes], script_pubkey: bytes,
                        tx, input_index: int, prev_value: int = 0,
                        is_hashlock: bool = False) -> bool:
    """
    BIP-141/143 P2WSH verification.
    scriptPubKey: OP_0 0x20 <32-byte-SHA256(witness_script)>  (34 bytes)
    witness stack: [... args ..., witness_script]

    is_hashlock=True (C2 / C3 spend, or the REDEEM path of a C4 / C5): the witness is
        [... sigs ..., preimage, witness_script]
    i.e. the preimage is ALWAYS the item right before the witness_script (the position
    _find_hashlock_preimage / validate_hashlock_spend read). It is taken off the argument stack here,
    otherwise a multisig witness script would count the preimage as one more signature and fail. The
    preimage's value (SHA256 == secret_hash) is checked by validate_hashlock_spend() /
    resolve_c4_spend_path(), not here.

    Supported witness_script types:
      - m-of-n CHECKMULTISIG (e.g. 2-of-3, 14-of-15, etc.)
      - P2PKH  (OP_DUP OP_HASH160 <hash> OP_EQUALVERIFY OP_CHECKSIG)
      - P2PK   (<pubkey> OP_CHECKSIG)
      - Any other single-sig pattern using OP_CHECKSIG
    """
    try:
        if len(script_pubkey) != 34:
            return False
        if script_pubkey[0] != OP_0 or script_pubkey[1] != 0x20:
            return False
        expected_hash = script_pubkey[2:34]
        
        if not witness or len(witness) < 1:
            return False
        witness_script = witness[-1]
        witness_args = witness[:-1]
        
        actual_hash = hashlib.sha256(witness_script).digest()
        if actual_hash != expected_hash:
            return False

        # HASHLOCK: drop the preimage (the item just before the witness_script) from the arguments.
        if is_hashlock:
            if len(witness_args) < 1:
                return False
            witness_args = witness_args[:-1]
        
        # 1) m-of-n MULTISIG: ends with OP_CHECKMULTISIG
        if len(witness_script) >= 1 and witness_script[-1] == OP_CHECKMULTISIG:
            # BIP-141: witness stack for multisig is OP_0 <sig1> ... <sigm> <witness_script>
            return verify_multisig_script(
                stack=witness_args,
                redeem_script=witness_script,
                tx=tx,
                input_index=input_index,
                use_bip143=True,
                prev_value=prev_value
            )
        
        # 2) P2PKH inside P2WSH
        if (len(witness_script) == 25 and
                witness_script[0] == OP_DUP and
                witness_script[1] == OP_HASH160 and
                witness_script[2] == 0x14 and
                witness_script[23] == OP_EQUALVERIFY and
                witness_script[24] == OP_CHECKSIG):
            if len(witness_args) < 2:
                return False
            signature = witness_args[0]
            pubkey = witness_args[1]
            pubkey_hash = witness_script[3:23]
            if hash160(pubkey) != pubkey_hash:
                return False
            if not signature:
                return False
            sighash_type = signature[-1]
            signature_der = signature[:-1]
            tx_digest = get_bip143_digest(tx, input_index, witness_script, prev_value, sighash_type)
            return verify_signature(signature_der, pubkey, tx_digest)
        
        # 3) P2PK inside P2WSH
        if ((len(witness_script) == 35 and witness_script[0] == 0x21 and witness_script[-1] == OP_CHECKSIG) or
                (len(witness_script) == 67 and witness_script[0] == 0x41 and witness_script[-1] == OP_CHECKSIG)):
            if len(witness_args) < 1:
                return False
            signature = witness_args[0]
            if not signature:
                return False
            pubkey = witness_script[1:-1]
            sighash_type = signature[-1]
            signature_der = signature[:-1]
            tx_digest = get_bip143_digest(tx, input_index, witness_script, prev_value, sighash_type)
            return verify_signature(signature_der, pubkey, tx_digest)
        
        # 4) Generic single-sig P2WSH: any script ending in OP_CHECKSIG
        if len(witness_script) >= 1 and witness_script[-1] == OP_CHECKSIG:
            if len(witness_args) < 2:
                return False
            signature = witness_args[0]
            pubkey = witness_args[1]
            if not signature:
                return False
            sighash_type = signature[-1]
            signature_der = signature[:-1]
            tx_digest = get_bip143_digest(tx, input_index, witness_script, prev_value, sighash_type)
            return verify_signature(signature_der, pubkey, tx_digest)
        
        return False
    
    except Exception:
        return False


def verify_p2wpkh_script(witness: List[bytes], script_pubkey: bytes,
                         tx, input_index: int, prev_value: int = 0,
                         is_hashlock: bool = False) -> bool:
    """
    Verify P2WPKH (SegWit) script.

    Plain spend:   witness = [sig, pubkey]
    is_hashlock:   witness = [sig, pubkey, preimage] (C2/C3 output). The preimage stays in
                   the serialized transaction (it is consensus data) but is not part of the
                   signature check, which only needs sig and pubkey; its value is checked
                   by validate_hashlock_spend.
    """
    try:
        if len(script_pubkey) != 22:
            return False
        if script_pubkey[0] != OP_0 or script_pubkey[1] != 0x14:
            return False
        
        pubkey_hash = script_pubkey[2:22]
        
        if len(witness) != (3 if is_hashlock else 2):
            return False
        
        signature = witness[0]
        pubkey = witness[1]
        
        if hash160(pubkey) != pubkey_hash:
            return False
        
        if len(signature) == 0:
            return False
        
        signature_der = signature[:-1]
        sighash_type = signature[-1]
        
        script_code = bytes([OP_DUP, OP_HASH160, 0x14]) + pubkey_hash + bytes([OP_EQUALVERIFY, OP_CHECKSIG])
        tx_digest = get_bip143_digest(tx, input_index, script_code, prev_value, sighash_type)
        
        return verify_signature(signature_der, pubkey, tx_digest)
    
    except Exception:
        return False


def verify_transaction_script(tx, input_index: int, prev_script_pubkey: bytes,
                              witness: Optional[List[bytes]] = None,
                              prev_value: int = 0,
                              condition_flag: int = 0,
                              is_hashlock_override: Optional[bool] = None) -> bool:
    """
    Main entry point for script verification
    Routes to appropriate verification function based on script type.

    condition_flag: the flag of the output being spent. For a HASHLOCK output (0xC2, or
    0xC3) the unlocking data carries a preimage as well, so P2SH (classic and nested
    SegWit) and P2WPKH are told with is_hashlock=True.

    is_hashlock_override: for a C4 or C5 output (0xC4 / 0xC5, refund-capable locks) the caller resolves
    which of the two spend paths applies BEFORE calling this function and passes the matching
    owner script (the redeem owner's script_pubkey or the refund_script) as prev_script_pubkey.
    Whether the unlocking data carries a preimage then depends on the resolved PATH (redeem:
    yes, refund: no), not on condition_flag alone, so the caller says it explicitly. Leave it
    None for C1/C2/C3, which have only one possible owner and path. (C5 is resolved exactly like C4.)
    """
    if input_index >= len(tx.vin):
        return False
    
    script_sig = tx.vin[input_index].script_sig
    if is_hashlock_override is not None:
        is_hashlock = bool(is_hashlock_override)
    else:
        is_hashlock = condition_flag in HASHLOCK_FLAGS
    
    # P2PKH
    if len(prev_script_pubkey) == 25 and prev_script_pubkey[0] == OP_DUP:
        return verify_p2pkh_script(script_sig, prev_script_pubkey, tx, input_index)
    
    # P2SH
    elif len(prev_script_pubkey) == 23 and prev_script_pubkey[0] == OP_HASH160:
        return verify_p2sh_script(script_sig, prev_script_pubkey, tx, input_index, witness, prev_value,
                                  is_hashlock=is_hashlock)
    
    # P2WPKH: OP_0 0x14 <20-byte-hash>  (22 bytes)
    elif len(prev_script_pubkey) == 22 and prev_script_pubkey[0] == OP_0 and prev_script_pubkey[1] == 0x14:
        if witness:
            return verify_p2wpkh_script(witness, prev_script_pubkey, tx, input_index, prev_value,
                                        is_hashlock=is_hashlock)
        return False
    
    # P2WSH: OP_0 0x20 <32-byte-sha256>  (34 bytes)
    elif len(prev_script_pubkey) == 34 and prev_script_pubkey[0] == OP_0 and prev_script_pubkey[1] == 0x20:
        if witness:
            return verify_p2wsh_script(witness, prev_script_pubkey, tx, input_index, prev_value,
                                       is_hashlock=is_hashlock)
        return False
    
    # P2PK
    elif (len(prev_script_pubkey) == 35 and prev_script_pubkey[0] == 0x21 and 
          prev_script_pubkey[-1] == OP_CHECKSIG) or \
         (len(prev_script_pubkey) == 67 and prev_script_pubkey[0] == 0x41 and 
          prev_script_pubkey[-1] == OP_CHECKSIG):
        
        try:
            pushes = parse_push_operations(script_sig)
            if len(pushes) < 1:
                return False
            
            signature = pushes[0]
            if len(signature) == 0:
                return False
            
            signature_der = signature[:-1] if len(signature) > 0 else signature
            sighash_type = signature[-1] if len(signature) > 0 else 0x01
            
            pubkey = prev_script_pubkey[1:-1]
            tx_digest = get_tx_digest_for_signing(tx, input_index, prev_script_pubkey, sighash_type)
            
            return verify_signature(signature_der, pubkey, tx_digest)
        
        except Exception:
            return False
    
    return False

# Script types verify_transaction_script actually supports (mirrors extract_address_from_script).
# A prev_script_pubkey outside this list is left unverified, exactly as before this check existed.
def _is_recognized_script(spk: bytes) -> bool:
    if not spk:
        return False
    if len(spk) == 25 and spk[0] == OP_DUP and spk[1] == OP_HASH160:
        return True
    if len(spk) == 23 and spk[0] == OP_HASH160:
        return True
    if len(spk) == 22 and spk[0] == OP_0 and spk[1] == 0x14:
        return True
    if len(spk) == 34 and spk[0] == OP_0 and spk[1] == 0x20:
        return True
    if len(spk) == 35 and spk[0] == 0x21 and spk[-1] == OP_CHECKSIG:
        return True
    if len(spk) == 67 and spk[0] == 0x41 and spk[-1] == OP_CHECKSIG:
        return True
    return False


def verify_input_signature(tx, input_index: int, utxo: dict,
                           script_override: Optional[bytes] = None,
                           is_hashlock_override: Optional[bool] = None) -> Tuple[bool, Optional[str]]:
    """
    Check that input `input_index` of `tx` actually unlocks `utxo` (real signature
    check, not just structure). Returns (True, None) when the check passes OR when
    the previous script is of a type this project doesn't verify (unrecognized/
    non-standard scripts) -- unchanged, permissive behaviour for those, same as
    before this function existed. P2SH (including P2SH-multisig) and P2WSH
    (including P2WSH-multisig) are fully verified, not treated as unsupported.

    script_override / is_hashlock_override: used for a C4 or C5 output, which have two owners. The caller
    (validate_c4_spend / validate_c5_spend) has already decided which path the input takes and passes the script that
    must sign it (the redeem owner's script_pubkey, or the refund_script) and whether the
    unlocking data carries a preimage (redeem yes, refund no). For every other output both stay None.
    """
    spk_raw = script_override if script_override is not None else utxo.get("script_pubkey")
    try:
        prev_script_pubkey = bytes.fromhex(spk_raw) if isinstance(spk_raw, str) else bytes(spk_raw or b"")
    except (ValueError, TypeError):
        return False, f"Input {input_index}: unreadable previous scriptPubKey"

    if not _is_recognized_script(prev_script_pubkey):
        return True, None  # unsupported script type: not enforced (unchanged behaviour)

    witness = tx.vin[input_index].witness
    flag = int(utxo.get("condition_flag") or 0)

    # For a HASHLOCK output (C2/C3) the unlocking data has a preimage after the signature data.
    # The verifiers are told through condition_flag and handle it themselves (P2WPKH / nested
    # SegWit: witness [sig, pubkey, preimage]; classic P2SH: preimage taken off the stack).
    # For a C4 / C5 output the caller passes is_hashlock_override (redeem path True, refund path False).
    if verify_transaction_script(tx, input_index, prev_script_pubkey, witness=witness,
                                 prev_value=utxo.get("value", 0), condition_flag=flag,
                                 is_hashlock_override=is_hashlock_override):
        return True, None
    return False, f"Input {input_index} ({tx.vin[input_index].prev_txid}:{tx.vin[input_index].vout}): signature verification failed"


def build_p2pkh_script(pubkey: bytes) -> bytes:
    """
    Build a P2PKH script: OP_DUP OP_HASH160 <hash160(pubkey)> OP_EQUALVERIFY OP_CHECKSIG.

    Accepts a public key (33 or 65 bytes) or an already-computed 20-byte hash160.
    """
    pubkey_hash = bytes(pubkey) if len(pubkey) == 20 else hash160(pubkey)
    return bytes([OP_DUP, OP_HASH160, 0x14]) + pubkey_hash + bytes([OP_EQUALVERIFY, OP_CHECKSIG])