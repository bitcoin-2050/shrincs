# Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org
"""The tests of what checks.py chooses to run, and counts: python3 -B -m unittest discover -s reproduce

The name of a test starts with what it proves: passing, breaking, neutral, inverse, derived.
"""

import pathlib
import re
import types
import unittest
import unittest.mock

import checks

CTEST_OUTPUT = """
 1/4 Test #1: suite.passing ....................   Passed    2.15 sec
 2/4 Test #2: suite.derived ....................***Not Run (Disabled)   0.00 sec
 3/4 Test #3: suite.neutral ....................***Skipped   0.10 sec
 4/4 Test #4: suite.breaking ...................***Failed    0.50 sec
100% tests passed, 0 tests failed out of 4
"""


def commands_of_all(known_compilers=True):
    """What each check runs on Linux, in words."""
    options = types.SimpleNamespace(quick=False, work=pathlib.Path("/work"), reference=pathlib.Path("/reference"),
                                    known_compilers=known_compilers)
    with unittest.mock.patch("platform.system", return_value="Linux"):
        chosen_checks = checks.Lists(options).all()
    return {check.title: [" ".join(map(str, command.arguments)) for command in check.commands]
            for check in chosen_checks}


class ChosenTestsTests(unittest.TestCase):
    def test_passing_each_label_that_chooses_tests_is_given_to_some(self):
        words = " ".join(sum(commands_of_all().values(), []))
        labels = set(re.findall(r"--label-(?:regex|exclude) (\S+)", words))
        self.assertNotEqual(labels, set())
        files = (checks.LIBRARY / "tests").rglob("CMakeLists.txt")
        declarations = "\n".join(file.read_text(encoding="utf-8") for file in files)
        for label in "|".join(labels).split("|"):
            self.assertRegex(declarations, rf"LABELS {label}\)")

    def test_breaking_a_test_that_did_not_pass_is_not_counted(self):
        self.assertEqual(len(re.findall(checks.PASSED_TESTS, CTEST_OUTPUT, re.MULTILINE)), 1)

    def test_neutral_a_warning_of_an_unknown_compiler_stops_nothing(self):
        for known_compilers, setting in ((True, "ON"), (False, "OFF")):
            words = " ".join(sum(commands_of_all(known_compilers).values(), []))
            settings = re.findall(r"_WARNINGS_AS_ERRORS=(\w+)", words)
            self.assertEqual(set(settings), {setting}, known_compilers)

    def test_neutral_the_first_suite_leaves_out_what_another_check_runs(self):
        commands = commands_of_all()
        suite = next(iter(commands.values()))
        for label in re.findall(r"--label-exclude (\S+)", " ".join(suite)):
            others = " ".join(sum(commands.values(), []))
            self.assertIn(f"--label-regex {label}", others)

    def test_passing_each_other_compiler_of_the_machine_builds_and_tests_the_library(self):
        with unittest.mock.patch("shutil.which", return_value=None):
            self.assertFalse(any(f"{compiler}, optimised" in commands_of_all() for compiler in checks.OTHER_COMPILERS))
        with unittest.mock.patch("shutil.which", side_effect=lambda name: name if name == "gcc-12" else None):
            commands = " ".join(commands_of_all()["gcc-12, optimised"])
        self.assertIn("-DCMAKE_C_COMPILER=gcc-12 ", commands)
        self.assertIn("ctest", commands)

    def test_inverse_each_program_of_the_fuzzer_has_its_check(self):
        words = " ".join(sum(commands_of_all().values(), []))
        targets = [file.stem for file in (checks.LIBRARY / "fuzz").glob("fuzz_*.c")]
        self.assertNotEqual(targets, [])
        for target in targets:
            self.assertIn(f"/{target} ", words)

    def test_derived_each_engine_of_the_header_has_its_processor(self):
        header = (checks.LIBRARY / "include/shrincs.h").read_text(encoding="utf-8")
        enumeration = header.split("typedef enum shrincs_engine {")[1].split("} shrincs_engine;")[0]
        engines = set(re.findall(r"SHRINCS_ENGINE_(\w+) = \d", enumeration)) - {"PORTABLE"}
        processors = [processor for processors in checks.PROCESSORS.values() for processor in processors]
        self.assertEqual(len({processor.engine for processor in processors}), len(engines))

    def test_derived_the_engine_expected_is_the_first_whose_instructions_are_there(self):
        for words, engine in (("sse2 ssse3 sse4_1", "portable"), ("sse2 ssse3 sse4_1 avx2", "avx2"),
                              ("ssse3 sse4_1 sha_ni", "x86"), ("ssse3 sse4_1 avx2 sha_ni", "x86")):
            self.assertEqual(checks.engine_with(checks.PROCESSORS["x86_64"], set(words.split())), engine, words)

    def test_derived_the_image_has_a_compiler_that_once_refused_an_engine(self):
        packages = (checks.LIBRARY / "reproduce/Dockerfile").read_text(encoding="utf-8").split()
        self.assertTrue({"gcc-11", "gcc-12"} & set(packages) & set(checks.OTHER_COMPILERS))

    def test_derived_only_the_image_says_that_its_compilers_are_known(self):
        folder = checks.LIBRARY / "reproduce"
        self.assertIn('"--known-compilers"]', (folder / "Dockerfile").read_text(encoding="utf-8"))
        self.assertNotIn("--known-compilers", (checks.LIBRARY / "reproduce.sh").read_text(encoding="utf-8"))

    def test_derived_no_check_chooses_a_test_by_its_name(self):
        for title, commands in commands_of_all().items():
            for command in commands:
                self.assertNotRegex(command, r"^ctest .*(--tests-regex|--exclude-regex| -R | -E )", title)


if __name__ == "__main__":
    unittest.main()
