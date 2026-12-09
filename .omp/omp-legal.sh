#!/bin/sh
# Start the legal-assurance coordinator; no automatic swarm dispatch.
set -eu

repo=$(CDPATH='' cd -P "$(dirname "$0")/.." && pwd)
cd "$repo"

config=${OMP_LEGAL_CONFIG:-"$repo/.omp/legal/models.yml"}
model=${OMP_LEGAL_MODEL:-meta/muse-ember-1.1:max}
warn=${OMP_LEGAL_WARN_COST:-15}
max=${OMP_LEGAL_MAX_COST:-20}

if ! command -v omp >/dev/null 2>&1; then
    printf '%s\n' 'omp is not installed or is not on PATH.' >&2
    exit 127
fi

if [ ! -r "$config" ]; then
    printf 'Cannot read legal model overlay: %s\n' "$config" >&2
    exit 1
fi

# Catalogue checks are metadata-only; do not infer availability from them.
if [ "$model" = "meta/muse-ember-1.1:max" ]; then
    if ! omp models find muse-ember-1.1 | grep -q 'muse-ember-1.1'; then
        printf '%s\n' 'Ember not in OMP catalogue; register the provider per docs/agents/legal-assurance-omp.md.' >&2
        exit 1
    fi
    if [ -z "${META_API_KEY:-}" ]; then
        printf '%s\n' 'Set META_API_KEY for the explicit Meta provider before starting.' >&2
        exit 1
    fi
fi

printf 'Legal assurance: %s; warning $%s, stop threshold $%s.\n' "$model" "$warn" "$max" >&2
printf '%s\n' 'Agree scope, providers and budget before dispatch. Cost thresholds are not hard billing caps.' >&2

exec omp --config "$config" --model "$model" \
    --warn-cost="$warn" --max-cost="$max" "$@"
