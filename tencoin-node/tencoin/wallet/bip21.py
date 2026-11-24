"""
BIP-21 ("bitcoin:" style, here "tencoin:") payment URI construction.

tencoin:<address>?amount=<TEC>&label=<...>&message=<...>
All query values are URL-encoded; amount/label/message are omitted when empty.
"""

from urllib.parse import quote, urlencode
from typing import Optional

from ..utils.constants import TENOS_PER_TEC

SCHEME = "tencoin"


def build_payment_uri(address: str, amount_teno: Optional[int] = None,
                       label: str = "", message: str = "") -> str:
    """
    Build a tencoin: URI. `amount_teno` is in Teno (1 TEC = 100,000,000 Teno);
    it is rendered as a decimal TEC amount in the URI, trimmed of trailing
    zeros, per BIP-21 convention.
    """
    params = {}
    if amount_teno:
        tec = amount_teno / TENOS_PER_TEC
        amount_str = f"{tec:.8f}".rstrip("0").rstrip(".")
        params["amount"] = amount_str
    if label:
        params["label"] = label
    if message:
        params["message"] = message

    uri = f"{SCHEME}:{quote(address)}"
    if params:
        uri += "?" + urlencode(params, quote_via=quote)
    return uri
