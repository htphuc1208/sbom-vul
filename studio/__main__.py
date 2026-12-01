"""Run SBOM Studio on the local loopback interface."""

import argparse

import uvicorn


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the local SBOM Studio application")
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    uvicorn.run("studio.server:app", host="127.0.0.1", port=args.port)


if __name__ == "__main__":
    main()
