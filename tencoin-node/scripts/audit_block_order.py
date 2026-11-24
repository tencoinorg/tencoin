"""
Protocol-change check for the "parent before child" rule (see CHAIN_SPENDING.md).

Walks every block of a data directory and lists each one in which a transaction spends an output of a transaction
that does NOT come before it in the same block. The rule (constants.PARENT_BEFORE_CHILD_ACTIVATION_HEIGHT) may only
be switched on from genesis if this prints nothing; otherwise set the constant above the highest block listed.

    python scripts/audit_block_order.py <datadir>

Run it on a COPY of the data directory (opening a chain can repair / re-index its files).
Exit code 0: no violation; 1: violations found; 2: the chain could not be opened.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


def main(argv):
    if len(argv) != 2:
        print(__doc__)
        return 2
    from tencoin.blockchain.blockchain import Blockchain
    from tencoin.blockchain.validation import find_order_violations
    from tencoin.utils.constants import PARENT_BEFORE_CHILD_ACTIVATION_HEIGHT
    try:
        chain = Blockchain(argv[1])
    except Exception as e:                                  # noqa: BLE001
        print(f"cannot open {argv[1]}: {e!r}")
        return 2
    bad = []
    for height, block in enumerate(chain.blocks):
        for child, parent, vin in find_order_violations(block):
            bad.append((height, child, parent, vin))
            print(f"height {height}: tx #{child} input {vin} spends tx #{parent}, which is not in front of it")
    print(f"{len(chain.blocks)} block(s) checked, {len(bad)} violation(s); "
          f"PARENT_BEFORE_CHILD_ACTIVATION_HEIGHT = {PARENT_BEFORE_CHILD_ACTIVATION_HEIGHT}")
    if bad:
        top = max(b[0] for b in bad)
        print(f"=> set PARENT_BEFORE_CHILD_ACTIVATION_HEIGHT to at least {top + 1}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
