#!/bin/sh
# Get the latest version, then start the app. Usage: sh ~/site-safety/run.sh
cd "$(dirname "$0")" || exit 1
git pull --ff-only || echo "pull failed, running the old copy"
exec python scripts/app.py
