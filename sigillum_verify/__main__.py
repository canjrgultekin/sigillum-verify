"""Command line interface. Verification reads only the two supplied inputs."""

import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path

from . import InvalidSeal, __version__, verify


def main(argv=None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(
        description="Verify one .sgseal file offline / Tek bir .sgseal dosyasını çevrimdışı doğrula."
    )
    parser.add_argument("package", type=Path, help="Transaction package / İşlem paketi")
    parser.add_argument(
        "--key",
        type=Path,
        required=True,
        help="Trusted public key (PEM) / Güvenilir açık anahtar",
    )
    parser.add_argument(
        "--lang",
        choices=["tr", "en"],
        default="en",
        help="Output language / Sonuç dili",
    )
    parser.add_argument(
        "--json", action="store_true", help="Machine-readable output / JSON çıktısı"
    )
    parser.add_argument("--version", action="version", version=__version__)
    args = parser.parse_args(argv)
    tr = args.lang == "tr"
    try:
        data = verify(args.package.read_bytes(), args.key.read_bytes())
    except (InvalidSeal, OSError, MemoryError) as error:
        code = error.code if isinstance(error, InvalidSeal) else "input"
        if args.json:
            print(json.dumps({"valid": False, "reason": code}))
        else:
            print("Doğrulama başarısız." if tr else "Verification failed.", f"[{code}]")
        return 2 if code == "input" else 1

    if args.json:
        print(json.dumps({"valid": True, **asdict(data)}))
    elif tr:
        print("Mühür ve işlem bütünlüğü doğrulandı.")
        print(f"İşlem {data.transaction_id} / {data.step_count} adım")
        print(f"Açık anahtar parmak izi {data.key_id}")
        if data.limited:
            print("İşlem sınırlı gözlemle kaydedilmiş.")
    else:
        print("Seal and transaction integrity verified.")
        print(f"Transaction {data.transaction_id} / {data.step_count} steps")
        print(f"Public key fingerprint {data.key_id}")
        if data.limited:
            print("Observation was limited at capture.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
