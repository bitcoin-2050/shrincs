# Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org
"""Writes the first inputs of the fuzz targets, from the vectors of the tests.

Usage: python3 fuzz/make_seeds.py <output directory>

  <output directory>/verify   one input per reference signature, in the layout fuzz_verify.c reads
  <output directory>/state    a valid record, a damaged one, and bytes that are no record
"""

import pathlib
import sys

VECTOR_FILE = pathlib.Path(__file__).resolve().parent.parent / "tests" / "data" / "reference-0e04c857.txt"
EMPTY_FIELD = "-"


def bytes_of(field):
    return b"" if field == EMPTY_FIELD else bytes.fromhex(field)


def verify_seed(line):
    """One byte of context length, two of message length, the key, the context, the message, the signature."""
    label, _accepted, message, context, public_key, signature = line.split()
    message, context = bytes_of(message), bytes_of(context)
    header = bytes([len(context)]) + len(message).to_bytes(2, "big")
    return label, header + bytes_of(public_key) + context + message + bytes_of(signature)


def write_verify_seeds(directory):
    directory.mkdir(parents=True, exist_ok=True)
    lines = VECTOR_FILE.read_text(encoding="ascii").splitlines()
    vectors = [line for line in lines if line and not line.startswith("#")]
    for number, line in enumerate(vectors):
        label, seed = verify_seed(line)
        (directory / f"{number:03d}-{label}").write_bytes(seed)
    return len(vectors)


def write_state_seeds(directory):
    directory.mkdir(parents=True, exist_ok=True)
    seeds = {
        "valid-counter-0": bytes([0, 0]),
        "valid-last-counter": bytes([0, 200]),
        "spent-budget": bytes([0, 201]),
        "damaged-counter": bytes([0, 5, 63, 1]),
        "raw-bytes": bytes([1]) + b"SHRSTAT1" + bytes(88),
    }
    for name, seed in seeds.items():
        (directory / name).write_bytes(seed)
    return len(seeds)


def main():
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    output = pathlib.Path(sys.argv[1])
    print(f"{write_verify_seeds(output / 'verify')} seeds in {output / 'verify'}")
    print(f"{write_state_seeds(output / 'state')} seeds in {output / 'state'}")


if __name__ == "__main__":
    main()
