# Contributing

Bug reports and small, focused fixes are welcome. Read this page first: a pull request that breaks one of these rules is closed without review.

These rules are for contributions from outside.

## Language models

You may use one as a tool. The change is still yours, and you answer for it:

- you know the language, and you could have written the change yourself;
- you have read every line, you know what it does and what it touches, and you can explain it without help;
- you write the pull request, the issues, the comments and the answers yourself, in your own words. If you quote a model, say so, and say why it matters;
- no agent opens a pull request or an issue, comments or reviews on its own;
- no tool is named as the author or a co-author of a commit.

A contribution that does not follow this can be closed without review. Your English does not need to be perfect.

## Before you write code

- Open an issue first, and wait for an answer. Only an obvious fix of a few lines can skip it.
- One pull request, one subject. No reformatting, renaming or cleanup along the way.
- No new dependency: the library calls the C standard library and nothing else. It allocates nothing.
- No code copied from another project, whatever its license. Name the work you learned from.

## Code

- Whole names, short functions, one thing per function.
- Every length is checked before a byte is read. No `abort`, no `assert` on data that comes from outside.
- C99 without extensions, no variable-length array. What needs a processor or a compiler is behind an option, with its portable version beside it.
- No branch and no memory address depends on a secret. Buffers that held one are wiped.
- Errors say what failed, where and why. None is ignored.
- Comments say why, not what.

These must pass, without a warning. The settings of the format are for clang-format 23: an older one can stop at a setting that it does not know, as the one of Apple does.

```sh
clang-format --dry-run -Werror include/*.h src/*.[ch] tests/*.[ch] tests/support/*.h
cmake -B build -DBITCOIN2050_SHRINCS_WARNINGS_AS_ERRORS=ON
cmake --build build
ctest --test-dir build --output-on-failure
```

## Tests

Every change comes with its tests. The name of a test starts with what it proves (`test_passing_` and so on in the C suite):

- `passing_` the expected path works
- `breaking_` the wrong path is refused, with the exact error
- `neutral_` what must not change does not
- `inverse_` the other way round gives back the start
- `derived_` a consequence holds: an invariant, a format, an order

A bug fix has a test that fails without it. Never change an existing test to make it pass.

A change to the verifier or the signer also passes `python3 -I tests/plant_faults.py <empty folder>`: it plants faults one at a time, and the tests must catch every one of them. A new check brings its own fault.

`python3 -I tests/differential/check_vectors.py`, with the reference of the BIP at its last commit, says whether its text has moved: run it before each release.

## Bitcoin rules

Anything that touches consensus, a protocol or a file format cites its source: a BIP, a specification, or a block of the main chain that shows it. "Everyone does it" is not a source.

## Speed

A pull request that claims to be faster gives the numbers before and after, the machine, and the command to run them again. Both sides do the same work.

## Commits

- Your real name, and a sign-off on each commit (`git commit -s`). It certifies the [Developer Certificate of Origin](https://developercertificate.org): the work is yours to give.
- A short subject that says what changed. The body says why.
- Your contribution is under the license of this repository.

## What gets closed

- Typo-only pull requests, badges, mass renames, dependency bumps nobody asked for.
- Changes with no issue, no test, or no reason given.
- Advertising, tokens, and requests for an airdrop or a listing.

No answer is promised within a given time, and a good patch can still be refused.

## Conduct

Talk about the code, not the person. Insults, harassment and spam get the account blocked.

## Security

Never open an issue for a vulnerability. See [SECURITY.md](SECURITY.md).
