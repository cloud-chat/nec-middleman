#!/usr/bin/env bash
# Cloudchat NEC middleman - one-line install / update on a school's Ubuntu machine:
#   curl -fsSL https://raw.githubusercontent.com/cloud-chat/nec-middleman/main/install.sh | sudo bash
# Downloads the latest version from GitHub and runs its installer. The first time it asks for the
# school's settings; after that it only updates the program (settings, state and logs are kept).
set -euo pipefail
REPO="cloud-chat/nec-middleman"
BRANCH="${BRANCH:-main}"
if [[ $EUID -ne 0 ]]; then echo "Run with sudo:  curl -fsSL https://raw.githubusercontent.com/$REPO/$BRANCH/install.sh | sudo bash"; exit 1; fi
command -v curl >/dev/null || { apt-get update -qq && apt-get install -y -qq curl ca-certificates >/dev/null; }
command -v tar  >/dev/null || { apt-get update -qq && apt-get install -y -qq tar >/dev/null; }
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
echo "Downloading the NEC middleman ($REPO, $BRANCH)..."
curl -fsSL "https://codeload.github.com/$REPO/tar.gz/refs/heads/$BRANCH" -o "$TMP/pkg.tar.gz"
mkdir -p "$TMP/src" && tar -xzf "$TMP/pkg.tar.gz" -C "$TMP/src" --strip-components=1
[[ -f "$TMP/src/install-middleman.sh" ]] || { echo "Download did not contain install-middleman.sh"; exit 1; }
echo "Version: $(head -1 "$TMP/src/README.md" | sed 's/^# //')"
bash "$TMP/src/install-middleman.sh"
