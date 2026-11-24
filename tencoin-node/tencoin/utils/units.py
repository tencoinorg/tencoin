"""
Display units for amounts (GUI only).

The node, the wallet, the RPC and the files on disk always work in Teno (the smallest unit,
1 TEC = 10**8 Teno). This module only decides how an amount is SHOWN and how an amount typed
into the GUI is read: Settings > Display > "Unit to show amounts in".

    TEC            1 TEC          = 100,000,000 Teno     (8 decimals)   <- default
    mTEC           1 mTEC         = 100,000 Teno         (5 decimals)
    uTEC (bits)    1 uTEC (bit)   = 100 Teno             (2 decimals)
    Teno           1 Teno         = 1 Teno               (0 decimals)

All arithmetic is exact integer / Decimal arithmetic (no floating point), so a number shown in
one unit and read back in the same unit is always the very same number of Teno.

BIP21 payment URIs (tencoin:...?amount=) are an interchange format and stay in TEC whatever
unit is selected; see wallet/bip21.py.
"""

from decimal import Decimal, InvalidOperation
from typing import Optional

from .constants import TENOS_PER_TEC

# name shown in the Settings menu, short suffix used next to a number, Teno per unit, decimals
UNITS = (
    ("TEC", "TEC", TENOS_PER_TEC, 8),
    ("mTEC", "mTEC", TENOS_PER_TEC // 1_000, 5),
    ("uTEC (bits)", "uTEC", TENOS_PER_TEC // 1_000_000, 2),
    ("Teno", "Teno", 1, 0),
)
UNIT_NAMES = tuple(u[0] for u in UNITS)
DEFAULT_UNIT = "TEC"
CONFIG_KEY = "gui_display_unit"

_BY_NAME = {u[0]: u for u in UNITS}
_current = DEFAULT_UNIT

for _name, _suffix, _per, _dec in UNITS:       # the table must be consistent: decimals == log10(Teno per unit)
    assert _per == 10 ** _dec


def normalize_unit(name) -> str:
    """Any stored / typed value -> a valid unit name (unknown values fall back to TEC)."""
    if name in _BY_NAME:
        return name
    text = str(name or "").strip().lower()
    for unit_name, suffix, _per, _dec in UNITS:
        if text in (unit_name.lower(), suffix.lower()):
            return unit_name
    if text in ("bits", "bit", "utec", "\u00b5tec", "ubtc (bits)", "ubtc", "\u00b5btc"):   # ubtc: pre-rename value
        return "uTEC (bits)"
    return DEFAULT_UNIT


def set_unit(name) -> str:
    """Select the unit used by every formatter below; returns the (normalized) name."""
    global _current
    _current = normalize_unit(name)
    return _current


def current_unit() -> str:
    return _current


def teno_per_unit(unit: Optional[str] = None) -> int:
    return _BY_NAME[normalize_unit(unit or _current)][2]


def decimals(unit: Optional[str] = None) -> int:
    return _BY_NAME[normalize_unit(unit or _current)][3]


def suffix(unit: Optional[str] = None) -> str:
    """Short text that follows a number: 'TEC', 'mTEC', 'uTEC' or 'Teno'."""
    return _BY_NAME[normalize_unit(unit or _current)][1]


def unit_label(unit: Optional[str] = None) -> str:
    """Name for column headers / placeholders, e.g. 'TEC', 'uTEC (bits)'."""
    return _BY_NAME[normalize_unit(unit or _current)][0]


def format_number(teno: int, unit: Optional[str] = None, plus: bool = False) -> str:
    """Teno -> exact decimal text in the unit, always with the unit's full number of decimals."""
    per = teno_per_unit(unit)
    places = decimals(unit)
    value = int(teno)
    sign = "-" if value < 0 else ("+" if plus and value > 0 else "")
    value = abs(value)
    if places == 0:
        return f"{sign}{value}"
    return f"{sign}{value // per}.{value % per:0{places}d}"


def format_amount(teno: int, unit: Optional[str] = None, plus: bool = False) -> str:
    """Teno -> '1.50000000 TEC' (number + unit suffix) in the selected unit."""
    return f"{format_number(teno, unit, plus)} {suffix(unit)}"


def parse_number(text: str, unit: Optional[str] = None, allow_zero: bool = False) -> int:
    """
    An amount typed in the unit -> Teno, exactly (Decimal, no floating point). Accepts '.' or ',' as
    decimal mark. A value that is not a whole number of Teno is rounded to the nearest Teno (the TEC
    field has always done that). ValueError for anything that is not a (positive) number.
    """
    try:
        value = Decimal((text or "").strip().replace(",", "."))
        if not value.is_finite() or value < 0 or (value == 0 and not allow_zero):
            raise ValueError
        return int((value * teno_per_unit(unit)).to_integral_value())
    except (ArithmeticError, ValueError, InvalidOperation):
        raise ValueError(f"Enter a positive amount in {unit_label(unit)}.") from None


def teno_to_unit_text(teno: int, unit: Optional[str] = None) -> str:
    """Like format_number but without trailing zeros (nice for filling an input box)."""
    text = format_number(teno, unit)
    if "." in text:
        text = text.rstrip("0").rstrip(".")
    return text or "0"
