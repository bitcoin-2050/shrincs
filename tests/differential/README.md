# Compare it with another implementation

`shrincs_oracle` is this library behind a line protocol: a request on its standard input, an answer on its standard output. The commands are at the top of [commands.h](commands.h). It is a development tool, built only on request.

Against the reference of the BIP, which is written in Python:

```sh
cmake -B build -DBITCOIN2050_SHRINCS_BUILD_DIFFERENTIAL=ON
cmake --build build
python3 -I tests/differential/compare_with_reference.py build/tests/differential/shrincs_oracle \
    <folder of the BIP's shrincs.py> 1000 any-seed
```

The reference is `impl/shrincs.py` of [SHRINCS/shrincs-bip](https://github.com/SHRINCS/shrincs-bip) at commit `dfc4508`. The script checks its SHA-256 before it runs it. It compares keys and signatures byte for byte, then verdicts on signatures changed in fourteen ways.

Two other scripts need only the reference: `check_vectors.py` makes the vectors of [../data](../data/README.md) again and says what differs, and `make_isolating_vectors.py` writes the signatures in which one check of the verifier decides alone.

Another implementation, in Rust or anything else, can answer the same protocol and be compared the same way.
