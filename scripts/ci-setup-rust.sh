#!/usr/bin/env bash
set -euo pipefail

# Install or reuse a stable Rust toolchain without relying on third-party
# actions. Works on GitHub-hosted runners and Forgejo's node:20-bookworm image.
targets="${1:-}"
components="${2:-}"

export PATH="$HOME/.cargo/bin:$PATH"

if ! command -v rustup >/dev/null 2>&1; then
  curl --proto '=https' --tlsv1.2 --retry 5 --retry-connrefused -sSf \
    https://sh.rustup.rs | sh -s -- -y --profile minimal \
    --default-toolchain stable --no-modify-path
fi

rustup toolchain install stable --profile minimal --no-self-update
rustup default stable

if [[ -n "$components" ]]; then
  IFS=',' read -r -a component_list <<< "$components"
  for component in "${component_list[@]}"; do
    component="${component//[[:space:]]/}"
    if [[ -n "$component" ]]; then
      rustup component add "$component"
    fi
  done
fi

if [[ -n "$targets" ]]; then
  IFS=',' read -r -a target_list <<< "$targets"
  for target in "${target_list[@]}"; do
    target="${target//[[:space:]]/}"
    if [[ -n "$target" ]]; then
      rustup target add "$target"
    fi
  done
fi

if [[ -n "${GITHUB_PATH:-}" ]]; then
  if ! grep -qxF "$HOME/.cargo/bin" "$GITHUB_PATH" 2>/dev/null; then
    printf '%s\n' "$HOME/.cargo/bin" >> "$GITHUB_PATH"
  fi
fi

cargo --version
rustc --version
