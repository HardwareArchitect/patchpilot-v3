#!/usr/bin/env bash
set -e

PROJECT_DIR="${1:-$HOME/PatchPilot}"

cd "$PROJECT_DIR"
python3 -m venv venv
source venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements_rpi.txt

echo "PatchPilot v3.1 installed."
echo "Run with:"
echo "  source venv/bin/activate && uvicorn api.main:app --host 0.0.0.0 --port 8090"
