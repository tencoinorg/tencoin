"""
PSTT - Partially Signed Tencoin Transaction.

The Tencoin counterpart of BIP-174 (PSBT v0) and BIP-370 (PSBT v2): a container that lets
several parties build, update, sign, combine, finalize and extract one transaction step by
step. Binary (.pstt), Base64 and hex forms are supported; P2PKH, P2PK, P2WPKH, P2SH
(multisig / nested SegWit), P2WSH (multisig) and the conditional outputs C1..C5 are covered.
"""

from .constants import (PSTT_BASE64_PREFIX, PSTT_FILE_EXTENSION, PSTT_MAGIC, PSTT_MIME_TYPE,
                        SIGHASH_ALL, SIGHASH_ANYONECANPAY, SIGHASH_NONE, SIGHASH_SINGLE)
from .errors import (PSTTCombineError, PSTTError, PSTTExtractError, PSTTFinalizeError,
                     PSTTFormatError, PSTTRoleError, PSTTSigningError, UnsupportedScriptError)
from .model import PSTT, PSTTInput, PSTTOutput, format_path, parse_path
from .roles import (SignResult, analyze, decode, extract, finalize, finalize_input, sign, sign_hd,
                    verify_partial_sigs)
from .sighash import legacy_sighash, segwit_v0_sighash

__all__ = [
    "PSTT", "PSTTInput", "PSTTOutput", "parse_path", "format_path",
    "sign", "sign_hd", "finalize", "finalize_input", "extract", "analyze", "decode",
    "verify_partial_sigs", "SignResult", "legacy_sighash", "segwit_v0_sighash",
    "PSTTError", "PSTTFormatError", "PSTTRoleError", "PSTTCombineError", "PSTTSigningError",
    "PSTTFinalizeError", "PSTTExtractError", "UnsupportedScriptError",
    "PSTT_MAGIC", "PSTT_FILE_EXTENSION", "PSTT_MIME_TYPE", "PSTT_BASE64_PREFIX",
    "SIGHASH_ALL", "SIGHASH_NONE", "SIGHASH_SINGLE", "SIGHASH_ANYONECANPAY",
]
