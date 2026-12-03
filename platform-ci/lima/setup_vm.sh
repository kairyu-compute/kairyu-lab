#!/usr/bin/env bash
set -euo pipefail

# Preflight storage and Lima validation helper for ARM64 Linux guest creation.
# Does not force VM creation if host free space is tight.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
YAML_PATH="${SCRIPT_DIR}/kairyu-arm64-linux.yaml"
VM_NAME="${KAIRYU_LIMA_VM:-kairyu-arm64}"
DISK_GB="${KAIRYU_LIMA_DISK_GB:-50}"
LIMA_TARGET_DIR="${LIMA_HOME:-${HOME}/.lima}"

if ! command -v limactl >/dev/null 2>&1; then
  echo "ERROR: limactl is not installed. Install with: brew install lima" >&2
  exit 1
fi

echo "Validating Lima configuration: ${YAML_PATH}"
limactl validate "${YAML_PATH}"

mkdir -p "${LIMA_TARGET_DIR}"
AVAIL_KB=$(df -k "${LIMA_TARGET_DIR}" | awk 'NR==2 {print $4}')
AVAIL_GB=$((AVAIL_KB / 1024 / 1024))
REQUIRED_GB=$((DISK_GB + 25))

echo "LIMA_HOME=${LIMA_TARGET_DIR} has ${AVAIL_GB} GiB available (recommended >= ${REQUIRED_GB} GiB for ${DISK_GB} GiB sparse disk)."
if [ "${AVAIL_GB}" -lt "${REQUIRED_GB}" ]; then
  echo "BLOCKED: Insufficient free space on ${LIMA_TARGET_DIR} (${AVAIL_GB} GiB < ${REQUIRED_GB} GiB)." >&2
  echo "Set LIMA_HOME=/path/to/external-ssd/kairyu-lima (or pass --disk 20GiB) before creating the VM." >&2
  exit 2
fi

if [ "${1:-}" = "--create" ]; then
  limactl start --name="${VM_NAME}" --disk="${DISK_GB}GiB" --tty=false "${YAML_PATH}"
else
  echo "Preflight passed. Run with --create when ready to provision ${VM_NAME}."
fi
