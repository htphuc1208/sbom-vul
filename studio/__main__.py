"""Run SBOM Studio (defaults to local loopback interface)."""

import argparse
import os

import uvicorn


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the SBOM Studio web application")
    parser.add_argument("--host", default=os.environ.get("SBOM_STUDIO_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("SBOM_STUDIO_PORT", "8765")))
    args = parser.parse_args()
    uvicorn.run("studio.server:app", host=args.host, port=args.port)


if __name__ == "__main__":
    main()
