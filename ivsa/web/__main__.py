"""Lancement de l'interface web IVSA : `python -m ivsa.web`."""

from __future__ import annotations

import argparse
import logging

import uvicorn


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="ivsa.web", description="Interface web locale d'audit de Trunks SIP ToIP."
    )
    parser.add_argument("--host", default="127.0.0.1", help="Adresse d'écoute (défaut : 127.0.0.1).")
    parser.add_argument("--port", type=int, default=8100, help="Port d'écoute (défaut : 8100).")
    parser.add_argument(
        "--workspace", default=None, help="Espace de travail (défaut : ~/.ivsa/workspace ou $IVSA_WORKSPACE)."
    )
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")

    if args.workspace:
        import os

        os.environ["IVSA_WORKSPACE"] = args.workspace

    from ivsa.web.app import create_app

    uvicorn.run(create_app(args.workspace), host=args.host, port=args.port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
