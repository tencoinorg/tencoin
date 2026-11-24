"""
Advertised node capabilities for this release (user-agent + services).
Legacy node1.py peers with empty version/services remain compatible.
"""

from .constants import NODE_VERSION, USER_AGENT, PROTOCOL_VERSION

# Service bits (uint32/uint64 in VERSION). Unknown bits from old nodes are ignored.
SERVICE_NETWORK = 1 << 0
SERVICE_P2P_V1 = 1 << 1
SERVICE_RELAY_TX = 1 << 2
SERVICE_RELAY_BLOCK = 1 << 3
SERVICE_WITNESS = 1 << 4
SERVICE_C1 = 1 << 5  # Native 0xC1 timelock
SERVICE_C2 = 1 << 6  # Native 0xC2 hashlock
# Added in 1.5.9. A peer that does not advertise a bit may still have the feature (older nodes
# only knew bits 0-6); a bit that IS set is a promise.
SERVICE_C3 = 1 << 7   # Native 0xC3 time lock + hash lock (dual lock)
SERVICE_C4 = 1 << 8   # Native 0xC4 refund lock (hash lock + expiry + refund owner)
SERVICE_P2PK = 1 << 9    # pay-to-public-key outputs
SERVICE_P2WSH = 1 << 10  # P2WSH (tc1q... 62-char) outputs
SERVICE_TMSG = 1 << 11   # TMSG on-chain messages (OP_RETURN "TMSG")
SERVICE_MEMPOOL = 1 << 12  # answers the `mempool` message (BIP35 style)
SERVICE_P2P_V2 = 1 << 13   # INV/GETDATA/NOTFOUND relay, ADDR2 (with timestamps), height in ping/pong
SERVICE_NETWORK_LIMITED = 1 << 14  # serves only recent blocks (pruned node), NOT the whole chain
SERVICE_C5 = 1 << 15  # Native 0xC5 full lock (time lock + hash lock + expiry + refund owner)

SERVICE_NAMES = {
    SERVICE_NETWORK: "NETWORK",
    SERVICE_P2P_V1: "P2P_V1",
    SERVICE_RELAY_TX: "RELAY_TX",
    SERVICE_RELAY_BLOCK: "RELAY_BLOCK",
    SERVICE_WITNESS: "WITNESS",
    SERVICE_C1: "C1",
    SERVICE_C2: "C2",
    SERVICE_C3: "C3",
    SERVICE_C4: "C4",
    SERVICE_P2PK: "P2PK",
    SERVICE_P2WSH: "P2WSH",
    SERVICE_TMSG: "TMSG",
    SERVICE_MEMPOOL: "MEMPOOL",
    SERVICE_P2P_V2: "P2P_V2",
    SERVICE_NETWORK_LIMITED: "NETWORK_LIMITED",
    SERVICE_C5: "C5",
}

# One line per service for the GUI (Peers tab > details) and `help`.
SERVICE_DESCRIPTIONS = {
    SERVICE_NETWORK: "Full node: keeps and serves the whole block chain",
    SERVICE_NETWORK_LIMITED: "Pruned node: serves only recent blocks, not the whole chain",
    SERVICE_P2P_V1: "Tencoin P2P protocol v1 (version, blocks, tx push)",
    SERVICE_P2P_V2: "P2P v2: INV / GETDATA / NOTFOUND relay, ADDR2 with timestamps, height in ping",
    SERVICE_RELAY_TX: "Relays unconfirmed transactions",
    SERVICE_RELAY_BLOCK: "Relays new blocks",
    SERVICE_WITNESS: "Understands witness (SegWit) data",
    SERVICE_MEMPOOL: "Answers the mempool request with its transaction list",
    SERVICE_C1: "Time lock outputs (0xC1)",
    SERVICE_C2: "Hash lock outputs (0xC2)",
    SERVICE_C3: "Time lock + hash lock outputs (0xC3)",
    SERVICE_C4: "Refund lock outputs (0xC4)",
    SERVICE_C5: "Full lock outputs: time lock + hash lock + expiry + refund (0xC5)",
    SERVICE_P2PK: "Pay-to-public-key outputs",
    SERVICE_P2WSH: "P2WSH outputs (tc1q... 62 characters)",
    SERVICE_TMSG: "TMSG encrypted on-chain messages",
}

CONFIG_TO_BIT = {
    "service_network": SERVICE_NETWORK,
    "service_p2p_v1": SERVICE_P2P_V1,
    "service_relay_tx": SERVICE_RELAY_TX,
    "service_relay_block": SERVICE_RELAY_BLOCK,
    "service_witness": SERVICE_WITNESS,
    "service_c1": SERVICE_C1,
    "service_c2": SERVICE_C2,
    "service_c3": SERVICE_C3,
    "service_c4": SERVICE_C4,
    "service_c5": SERVICE_C5,
    "service_p2pk": SERVICE_P2PK,
    "service_p2wsh": SERVICE_P2WSH,
    "service_tmsg": SERVICE_TMSG,
    "service_mempool": SERVICE_MEMPOOL,
    "service_p2p_v2": SERVICE_P2P_V2,
}

DEFAULT_SERVICES = (
    SERVICE_NETWORK
    | SERVICE_P2P_V1
    | SERVICE_RELAY_TX
    | SERVICE_RELAY_BLOCK
    | SERVICE_WITNESS
    | SERVICE_C1
    | SERVICE_C2
    | SERVICE_C3
    | SERVICE_C4
    | SERVICE_C5
    | SERVICE_P2PK
    | SERVICE_P2WSH
    | SERVICE_TMSG
    | SERVICE_MEMPOOL
    | SERVICE_P2P_V2
)


def services_from_config(config) -> int:
    """
    The service bits this node announces. A pruned node (prune_enabled) announces
    NETWORK_LIMITED instead of NETWORK: it must not be asked for old blocks.
    """
    flags = 0
    for key, bit in CONFIG_TO_BIT.items():
        if config is None or config.get(key, True):
            flags |= bit
    if config is not None and config.get("prune_enabled", False):
        flags &= ~SERVICE_NETWORK
        flags |= SERVICE_NETWORK_LIMITED
    return flags


def decode_services(value) -> int:
    """Parse services from VERSION payload; empty/legacy => NETWORK only (compatible)."""
    if value is None or value == "" or value == 0:
        return SERVICE_NETWORK
    if isinstance(value, str):
        try:
            return int(value, 16) if value.startswith("0") or all(c in "0123456789abcdefABCDEF" for c in value) else int(value)
        except ValueError:
            return SERVICE_NETWORK
    try:
        return int(value)
    except (TypeError, ValueError):
        return SERVICE_NETWORK


def service_names(flags: int) -> list:
    if not flags:
        return ["NETWORK"]  # legacy node1
    names = [name for bit, name in SERVICE_NAMES.items() if flags & bit]
    return names or ["NETWORK"]


def service_details(flags: int) -> list:
    """[{name, bit, description}] for every announced bit (what the Peers tab shows)."""
    if not flags:
        flags = SERVICE_NETWORK  # legacy node1
    return [{"name": SERVICE_NAMES[bit], "bit": bit.bit_length() - 1,
             "description": SERVICE_DESCRIPTIONS.get(bit, "")}
            for bit in SERVICE_NAMES if flags & bit]


def has_service(flags: int, bit: int) -> bool:
    """True only if the peer announced `bit` (legacy peers, flags == 0, announce nothing)."""
    return bool(flags) and bool(flags & bit)


def services_hex(flags: int) -> str:
    return f"{int(flags) & 0xFFFFFFFFFFFFFFFF:016x}"


def current_feature_list() -> dict:
    return {
        "client_version": NODE_VERSION,
        "user_agent": USER_AGENT,
        "protocolversion": PROTOCOL_VERSION,
        "services": service_names(DEFAULT_SERVICES),
        "op_return_max": 1024,
        "conditional_outputs": ["0xC1 TIMELOCK", "0xC2 HASHLOCK", "0xC3 TIMELOCK+HASHLOCK",
                                "0xC4 HASHLOCK+EXPIRY+REFUND",
                                "0xC5 TIMELOCK+HASHLOCK+EXPIRY+REFUND"],
    }
