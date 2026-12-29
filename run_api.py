#!/usr/bin/env python3
"""Launch the Business Rules Engine API.

Windows / macOS / Linux:

    python run_api.py                 # serves on http://127.0.0.1:8000
    python run_api.py --port 8080     # custom port
    python run_api.py --reload        # auto-reload while developing

Then open the interactive docs:

    Swagger UI : http://127.0.0.1:8000/docs
    ReDoc      : http://127.0.0.1:8000/redoc
"""
from __future__ import annotations

import argparse


def main() -> None:
    p = argparse.ArgumentParser(description="Run the bltf FastAPI backend")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8000)
    p.add_argument("--reload", action="store_true", help="auto-reload on code changes")
    args = p.parse_args()

    import uvicorn

    # Import string form so --reload works; falls back to the app object otherwise.
    target = "bltf.api:app"
    print(f"Starting bltf API on http://{args.host}:{args.port}")
    print(f"  Swagger UI : http://{args.host}:{args.port}/docs")
    print(f"  ReDoc      : http://{args.host}:{args.port}/redoc")
    uvicorn.run(target, host=args.host, port=args.port, reload=args.reload)


if __name__ == "__main__":
    main()
