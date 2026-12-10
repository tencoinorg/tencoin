"""Exceptions raised by the PSTT (Partially Signed Tencoin Transaction) package."""

from ..transaction.signer import SigningError


class PSTTError(Exception):
    """Base class of every PSTT error."""


class PSTTFormatError(PSTTError, ValueError):
    """The bytes / text are not a valid PSTT (bad magic, truncated, duplicate key, bad field ...)."""


class PSTTRoleError(PSTTError, ValueError):
    """An operation is not allowed in the current state (wrong version, not modifiable, mismatch ...)."""


class PSTTCombineError(PSTTRoleError):
    """Two PSTTs describe different transactions or carry conflicting data."""


class PSTTSigningError(PSTTError, SigningError):
    """A signature could not be produced (no usable UTXO, no matching key, unsupported script ...)."""


class PSTTFinalizeError(PSTTError, ValueError):
    """An input cannot be finalized yet (missing signatures, missing preimage, bad signature ...)."""


class PSTTExtractError(PSTTError, ValueError):
    """The transaction cannot be extracted because some input is not finalized."""


class UnsupportedScriptError(PSTTError, ValueError):
    """The script is valid but this library cannot sign / finalize it."""
