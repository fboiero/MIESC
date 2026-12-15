"""QR-Audit command line.

    python -m qraudit utxos.csv [--revealed revealed.txt] [--json report.json]

utxos.csv columns: outpoint,value_sats,address_or_script[,label]
  address_or_script is a Bitcoin address or a hex scriptPubKey.
revealed.txt (optional): one address or hex scriptPubKey per line that has ever been spent
  from (its key or script is public). Export it from your own wallet or node.

Everything runs locally; nothing is sent anywhere.
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path

from .addresses import script_pubkey
from .classify import Coin, assess, summary


def _spk(s: str) -> bytes:
    s = s.strip()
    try:
        return bytes.fromhex(s)
    except ValueError:
        return script_pubkey(s)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Local quantum-exposure audit of Bitcoin UTXOs")
    ap.add_argument("utxos", type=Path)
    ap.add_argument("--revealed", type=Path)
    ap.add_argument("--json", type=Path)
    a = ap.parse_args(argv)
    coins = []
    with a.utxos.open() as fh:
        for row in csv.reader(fh):
            if not row or row[0].startswith("#") or row[0] == "outpoint":
                continue
            coins.append(Coin(row[0], int(row[1]), _spk(row[2]), row[3] if len(row) > 3 else ""))
    revealed = set()
    if a.revealed:
        revealed = {_spk(line) for line in a.revealed.read_text().splitlines() if line.strip()}
    res = assess(coins, revealed)
    s = summary(res)
    print(f"{'#':>3}  {'exposure':10} {'type':13} {'value (BTC)':>14}  outpoint  label")
    for r in res:
        print(
            f"{r.priority:>3}  {r.exposure:10} {r.coin.script_type:13} "
            f"{r.coin.value_sats / 1e8:>14.8f}  {r.coin.outpoint}  {r.coin.label}"
        )
    print(
        f"\nexposed at rest: {s['exposed_value_sats'] / 1e8:.8f} BTC "
        f"({100 * s['exposed_share']:.1f}% of audited value)"
    )
    if a.json:
        a.json.write_text(
            json.dumps(
                {
                    "summary": s,
                    "coins": [
                        {
                            "priority": r.priority,
                            "outpoint": r.coin.outpoint,
                            "exposure": r.exposure,
                            "script_type": r.coin.script_type,
                            "value_sats": r.coin.value_sats,
                            "label": r.coin.label,
                        }
                        for r in res
                    ],
                },
                indent=2,
            )
            + "\n"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
