#!/usr/bin/env bash
set -euo pipefail

binary_path="${1:-target/release/fortress.exe}"
package_dir="${2:-target/release/Fortress Windows}"
age_bundle_dir="${3:-}"
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd "$script_dir/.." && pwd)"
icon_path="$repo_root/assets/Fortress.ico"

if [[ ! -f "$binary_path" ]]; then
  echo "Binary not found: $binary_path" >&2
  exit 1
fi
if [[ ! -f "$icon_path" ]]; then
  echo "Windows application icon not found: $icon_path" >&2
  exit 1
fi
if [[ -z "$package_dir" || "$package_dir" == "/" || "$package_dir" == "." || "$package_dir" == ".." ]]; then
  echo "Refusing unsafe Windows package path: $package_dir" >&2
  exit 1
fi

if [[ -z "$age_bundle_dir" ]]; then
  age_bundle_dir="$("$script_dir/fetch-age.sh" windows x86_64)"
fi
if [[ ! -x "$age_bundle_dir/age.exe" || ! -x "$age_bundle_dir/age-keygen.exe" || ! -f "$age_bundle_dir/LICENSE" ]]; then
  echo "Complete bundled age files not found: $age_bundle_dir" >&2
  exit 1
fi

rm -rf "$package_dir"
mkdir -p "$package_dir"
cp "$binary_path" "$package_dir/Fortress.exe"
cp "$age_bundle_dir/age.exe" "$package_dir/age.exe"
cp "$age_bundle_dir/age-keygen.exe" "$package_dir/age-keygen.exe"
cp "$age_bundle_dir/LICENSE" "$package_dir/age-LICENSE.txt"
cp "$icon_path" "$package_dir/Fortress.ico"
cp "$repo_root/assets/Noto-CJK-LICENSE.txt" "$package_dir/Noto-CJK-LICENSE.txt"

run_windows_binary() {
  local binary_path="$1"
  if [[ "${OS:-}" == "Windows_NT" ]]; then
    "$binary_path" --version >/dev/null
  elif command -v wine >/dev/null 2>&1; then
    wine "$binary_path" --version >/dev/null
  else
    echo "wine not available; skipping runtime smoke test for $(basename "$binary_path")" >&2
  fi
}

run_windows_binary "$package_dir/age.exe"
run_windows_binary "$package_dir/age-keygen.exe"
echo "Created Windows package: $package_dir"
