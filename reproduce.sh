#!/bin/sh
# Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org
#
# Builds and tests the library in every way we know, and prints one line for each check. It ends with
# status 0 only if all of them passed.
#
#   ./reproduce.sh                  all the checks, in Docker
#   ./reproduce.sh --quick          the main ones, in about twenty minutes
#   ./reproduce.sh --only fuzzing   those whose name holds this word
#   ./reproduce.sh --here ...       with the programs of this machine, without Docker
#
# DOCKER_DEFAULT_PLATFORM=linux/amd64 runs them on another kind of processor: Docker emulates it, slowly.
# DOCKER_RUN_OPTIONS="--cpus 4 --memory 8g" limits the container.
# With --here, CLANG and GCC give the paths of the compilers.
#
# The full output of each check goes to the folder reproduce-results. What is run is in reproduce/checks.py.
set -eu
cd "$(dirname "$0")"
image=bitcoin2050-shrincs-checks
results=reproduce-results

rm -rf "$results"
mkdir "$results"

if [ "${1:-}" = --here ]; then
    shift
    reproduce/fetch.sh "$results/reference"
    exec python3 -B reproduce/checks.py --results "$results" --work "$results/work" \
        --reference "$results/reference" "$@"
fi

echo "Building the image: some minutes the first time, seconds after that."
if ! docker build --tag "$image" --file reproduce/Dockerfile . > "$results/image.txt" 2>&1; then
    tail -n 30 "$results/image.txt" >&2
    echo "The image could not be built. The full output is in $results/image.txt." >&2
    exit 1
fi

# Without a network: the checks only have what the image holds. The processor of Docker tells them whether the
# one they see is emulated.
architecture=$(docker version --format '{{.Server.Arch}}')
# shellcheck disable=SC2086 # the options are several words
container=$(docker create --network none --init --env "DOCKER_ARCHITECTURE=$architecture" ${DOCKER_RUN_OPTIONS:-} \
    "$image" "$@")
trap 'docker rm --force "$container" > /dev/null' EXIT
trap 'exit 130' INT TERM
status=0
docker start --attach "$container" || status=$?
docker cp "$container:/results/." "$results" > /dev/null
exit "$status"
