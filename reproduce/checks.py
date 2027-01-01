# Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org
"""The checks of this library, in the order they run. ../reproduce.sh calls this program."""

import dataclasses
import os
import pathlib
import platform
import shutil
import sys

import run_checks
from run_checks import Check, Command

LIBRARY = pathlib.Path(__file__).resolve().parent.parent
CLANG = os.environ.get("CLANG", "clang")
GCC = os.environ.get("GCC", "gcc")
# Older and newer ones, tried when this machine has them. Each opens the instructions of a processor in its own way: GCC 11
# and 12, on 64-bit ARM, refused an engine that all the others built. The image has GCC 12.
OTHER_COMPILERS = ("gcc-11", "gcc-12", "gcc-13", "gcc-15", "clang-14", "clang-18", "clang-21", "clang-23")
JOBS = str(min(4, os.cpu_count() or 1))

ADDRESS_SANITIZER = "-O1 -fsanitize=address,undefined -fno-sanitize-recover=all"
MEMORY_SANITIZER = "-O1 -fsanitize=memory -fno-sanitize-recover=all -fno-omit-frame-pointer"
THREAD_SANITIZER = "-O1 -g -fsanitize=thread"
# The labels of tests/CMakeLists.txt. The search of the stack is the slowest test: it has its own optimisation levels,
# so once for each compiler is enough.
SEARCHES_THE_MEMORY, NEEDS_THIS_MACHINE = "searches_the_memory", "needs_this_machine"

# A test that is skipped or disabled is not counted.
PASSED_TESTS = r"^ *\d+/\d+ Test +#\d+: .* Passed "
FUZZED_INPUTS = r"^stat::number_of_executed_units: (\d+)"
PASSED_UNIT_TESTS = r" \.\.\. ok$"
# What a program of tests/ prints of each of its tests.
PASSED_CASES = r"^ok +test_"

# What the long comparisons draw. The same words give the same cases.
QUICK_CASES, ALL_CASES, SEED = "300", "20000", "reproduce"
FUZZING_SECONDS = 180
TIMING_MEASUREMENTS = "100000"


@dataclasses.dataclass(frozen=True)
class Processor:
    """A processor with instructions for SHA-256: how the tests name their engine, and how QEMU imitates it."""

    engine: str
    title: str
    # How the names of the faults planted in its engine begin (tests/plant_faults.py).
    faults: str
    # The words by which Linux says that the instructions are there.
    instructions: frozenset
    # The model that QEMU imitates.
    model: str = "max"
    # A model that QEMU imitates without them, when it has one.
    model_without: str = ""


# For each machine, the engine that the library prefers comes first.
PROCESSORS = {
    "aarch64": (Processor("arm", "64-bit ARM", "ARM: ", frozenset({"sha2"})),),
    "x86_64": (
        Processor("x86", "x86-64", "x86-64: ", frozenset({"sha_ni", "ssse3", "sse4_1"}), model_without="Nehalem"),
        Processor("avx2", "x86-64 without SHA instructions", "AVX2: ", frozenset({"avx2"}), model="Haswell"),
    ),
}
EXPECTED_ENGINE = "SHRINCS_TEST_EXPECTED_ENGINE"


def expected_engine():
    """The engine this processor should get, from what Linux says of it: the library is not asked. Nothing when
    the system is another one."""
    description = pathlib.Path("/proc/cpuinfo")
    if platform.machine() not in PROCESSORS or not description.exists():
        return ""
    return engine_with(PROCESSORS[platform.machine()], set(description.read_text(encoding="utf-8").split()))


def engine_with(processors, instructions):
    """The first engine whose instructions are all there."""
    return next((processor.engine for processor in processors if processor.instructions <= instructions), "portable")


def expecting(engine):
    """The variable that makes the tests fail when the detection finds another engine; none when nothing is known."""
    return {EXPECTED_ENGINE: engine} if engine else {}


def cxx_compiler(c_compiler):
    """The C++ side of a compiler of C: clang++-19 for clang-19. The projects that use the library need it."""
    folder, name = os.path.split(c_compiler)
    return os.path.join(folder, name.replace("clang", "clang++").replace("gcc", "g++"))


class Lists:
    """Makes the checks, given where the programs are built and where the reference of the BIP is."""

    def __init__(self, options):
        self.quick = options.quick
        self.work = options.work.resolve()
        self.reference = options.reference.resolve()
        # Each version of a compiler has warnings of its own: one that we have never seen must not stop anybody.
        self.warnings_as_errors = "ON" if options.known_compilers else "OFF"

    def command(self, *arguments, **environment):
        return Command(arguments, LIBRARY, environment)

    def build(self, name, compiler, *settings):
        """Configures and compiles in a folder of its own, a warning being an error of the compilers that we know."""
        folder = self.work / name
        return (
            self.command("cmake", "-S", LIBRARY, "-B", folder, f"-DCMAKE_C_COMPILER={compiler}",
                         f"-DCMAKE_CXX_COMPILER={cxx_compiler(compiler)}",
                         f"-DBITCOIN2050_SHRINCS_WARNINGS_AS_ERRORS={self.warnings_as_errors}", *settings),
            self.command("cmake", "--build", folder, "--parallel", JOBS),
        )

    def tests(self, name, *choice, engine=None):
        """The tests of a build. They fail if the detection does not find the engine they are told to expect."""
        environment = expecting(expected_engine() if engine is None else engine)
        return self.command("ctest", "--test-dir", self.work / name, "--parallel", JOBS, "--output-on-failure",
                            "--no-tests=error", *choice, **environment)

    def test_suite(self, title, name, compiler, *settings, is_quick=False, needed_programs=(), engine=None):
        """Every test but the search of the stack, on one build."""
        commands = (*self.build(name, compiler, *settings),
                    self.tests(name, "--label-exclude", SEARCHES_THE_MEMORY, engine=engine))
        return Check(title, commands, PASSED_TESTS, "tests", is_quick, needed_programs=needed_programs)

    def suites(self):
        checks = [
            self.test_suite("Clang, optimised", "clang", CLANG, is_quick=True),
            self.test_suite("GCC, optimised", "gcc", GCC, is_quick=True),
            self.test_suite("Clang, debug", "clang-debug", CLANG, "-DCMAKE_BUILD_TYPE=Debug"),
            self.test_suite("GCC, debug", "gcc-debug", GCC, "-DCMAKE_BUILD_TYPE=Debug"),
            self.test_suite("Clang, shared library", "clang-shared", CLANG, "-DBUILD_SHARED_LIBS=ON"),
            self.test_suite("GCC, shared library", "gcc-shared", GCC, "-DBUILD_SHARED_LIBS=ON"),
            self.test_suite("plain C, without the engines on instructions", "portable", CLANG,
                            "-DBITCOIN2050_SHRINCS_ARM_SHA2=OFF", "-DBITCOIN2050_SHRINCS_X86_SHA_NI=OFF",
                            "-DBITCOIN2050_SHRINCS_X86_AVX2=OFF", engine="portable"),
            self.test_suite("address and undefined-behaviour sanitizers", "sanitized", CLANG,
                            "-DCMAKE_BUILD_TYPE=Debug", f"-DCMAKE_C_FLAGS={ADDRESS_SANITIZER}", is_quick=True),
        ]
        # No C++ of theirs is asked for: the projects that use the library have checks of their own.
        checks += [self.test_suite(f"{compiler}, optimised", compiler, compiler, "-DCMAKE_CXX_COMPILER=", is_quick=True)
                   for compiler in OTHER_COMPILERS if shutil.which(compiler)]
        if platform.system() == "Linux":
            checks += [
                self.test_suite("memory sanitizer", "memory", CLANG, "-DCMAKE_BUILD_TYPE=Debug",
                                f"-DCMAKE_C_FLAGS={MEMORY_SANITIZER}"),
                # The compiler of musl has no C++, which the projects that use the library are written in.
                self.test_suite("musl instead of glibc", "musl", "musl-gcc", "-DCMAKE_CXX_COMPILER=",
                                needed_programs=("musl-gcc",)),
            ]
        return checks

    def stack_search(self, title, name, compiler, is_quick):
        commands = (*self.build(name, compiler), self.tests(name, "--label-regex", SEARCHES_THE_MEMORY))
        return Check(title, commands, PASSED_TESTS, "tests", is_quick)

    def jobs_on_several_threads(self):
        """The sanitizer of threads sees any byte that two jobs share. It does not run on an emulated processor."""
        if platform.system() != "Linux" or run_checks.is_emulated():
            return []
        commands = (*self.build("threads", CLANG, f"-DCMAKE_C_FLAGS={THREAD_SANITIZER}"),
                    self.command(self.work / "threads/tests/test_shrincs_threads"))
        return [Check("the jobs of a signature on several threads, thread sanitizer", commands, PASSED_CASES, "tests",
                      is_quick=True)]

    def other_processors(self):
        """The engines this processor cannot run, compiled for the one that can and run by QEMU, which imitates it."""
        if platform.system() != "Linux":
            return []
        checks = []
        for machine, processors in PROCESSORS.items():
            for processor in processors:
                if processor.engine != expected_engine():
                    checks += self.imitated_processor(machine, processor)
        return checks

    def imitated_processor(self, machine, processor):
        name, compiler, emulator = f"qemu-{processor.engine}", f"{machine}-linux-gnu-gcc", f"qemu-{machine}"
        libraries, faults = f"/usr/{machine}-linux-gnu", self.work / f"faults-{processor.engine}"
        runner = (emulator, "-cpu", processor.model, "-L", libraries)
        build = self.build(name, compiler, "-DCMAKE_SYSTEM_NAME=Linux", f"-DCMAKE_SYSTEM_PROCESSOR={machine}",
                           f"-DCMAKE_CROSSCOMPILING_EMULATOR={';'.join(runner)}", "-DCMAKE_CXX_COMPILER=")
        commands = [*build, self.tests(name, "--label-exclude", f"{SEARCHES_THE_MEMORY}|{NEEDS_THIS_MACHINE}",
                                       engine=processor.engine)]
        if processor.model_without:
            commands.append(self.command(emulator, "-cpu", processor.model_without, "-L", libraries,
                                         self.work / name / "tests/test_shrincs", **expecting("portable")))
        settings = {"CC": compiler, "RUNNER": " ".join(runner), **expecting(processor.engine)}
        needed = (compiler, emulator)
        return [
            Check(f"the engine of {processor.title}, run by QEMU", tuple(commands), PASSED_TESTS, "tests", is_quick=True,
                  needed_programs=needed),
            Check(f"every kind and size, by the engine of {processor.title}, run by QEMU",
                  (*self.build(f"{name}-oracle", compiler, "-DCMAKE_SYSTEM_NAME=Linux",
                               f"-DCMAKE_SYSTEM_PROCESSOR={machine}", "-DBITCOIN2050_SHRINCS_BUILD_DIFFERENTIAL=ON",
                               "-DBITCOIN2050_SHRINCS_BUILD_TESTS=OFF"),
                   self.command(sys.executable, "-I", LIBRARY / "tests/differential/sign_every_size.py",
                                " ".join((*runner, str(self.work / f"{name}-oracle/tests/differential/shrincs_oracle"))),
                                self.reference)),
                  rf"^(\d+) signatures of .*\(portable, {processor.engine}\)", "signatures", needed_programs=needed),
            Check(f"secrets left on the stack or in a register, {processor.title}, run by QEMU",
                  (*build, self.tests(name, "--label-regex", SEARCHES_THE_MEMORY, engine=processor.engine)),
                  PASSED_TESTS, "tests", needed_programs=needed),
            Check(f"faults planted in the engine of {processor.title}, run by QEMU",
                  (self.command("rm", "-rf", faults),
                   self.command(sys.executable, "-I", LIBRARY / "tests/plant_faults.py", faults,
                                processor.faults, **settings)),
                  r"^\d+ faults planted, (\d+) caught", "faults", needed_programs=needed),
        ]

    def installed_library(self, title, name):
        """The library installed from a build, then a C and a C++ program that find it with pkg-config."""
        prefix = self.work / f"{name}-installed"
        paths = {"PKG_CONFIG_PATH": f"{prefix}/lib/pkgconfig", "LD_LIBRARY_PATH": f"{prefix}/lib"}
        flags = "$(pkg-config --cflags --libs bitcoin2050_shrincs)"
        c_program, cxx_program = self.work / f"{name}-in-c", self.work / f"{name}-in-cxx"
        commands = (
            self.command("cmake", "--install", self.work / name, "--prefix", prefix),
            self.command("sh", "-c", f"cc -std=c99 examples/sign_and_verify.c {flags} -o {c_program}", **paths),
            self.command(c_program, **paths),
            self.command("sh", "-c", f"c++ -std=c++11 tests/consumers/main.cc {flags} -o {cxx_program}", **paths),
            self.command(cxx_program, **paths),
            self.command("echo", "2 programs used the installed library"),
        )
        return Check(title, (*self.build(name, CLANG, *self.shared(name)), *commands),
                     r"^(\d+) programs used", "programs", is_quick=True)

    @staticmethod
    def shared(name):
        return ("-DBUILD_SHARED_LIBS=ON", "-DCMAKE_INSTALL_LIBDIR=lib") if "shared" in name else (
            "-DCMAKE_INSTALL_LIBDIR=lib",)

    def oracle_build(self):
        return self.build("oracle", CLANG, "-DBITCOIN2050_SHRINCS_BUILD_DIFFERENTIAL=ON",
                          "-DBITCOIN2050_SHRINCS_BUILD_TESTS=OFF")

    def comparisons(self):
        oracle = self.work / "oracle/tests/differential/shrincs_oracle"
        cases = QUICK_CASES if self.quick else ALL_CASES
        scripts = LIBRARY / "tests/differential"
        return [
            Check("a signature of every kind and size, judged by the BIP's reference",
                  (*self.oracle_build(),
                   self.command(sys.executable, "-I", scripts / "sign_every_size.py", oracle, self.reference)),
                  r"^(\d+) signatures of", "signatures", is_quick=True),
            Check("drawn cases, valid and damaged, against the BIP's reference",
                  (*self.oracle_build(),
                   self.command(sys.executable, "-I", scripts / "compare_with_reference.py", oracle, self.reference,
                                cases, SEED)),
                  r"^(\d+) cases, 0 disagreements", "cases", is_quick=True),
            Check("signatures changed without the key, all refused",
                  (*self.build("changed", CLANG), self.command(self.work / "changed/tests/changed_signatures")),
                  r"^(\d+) changed signatures .*: 0 accepted, 0 disagreements$", "signatures"),
            Check("the test vectors, made again by the BIP's reference",
                  (self.command(sys.executable, "-I", scripts / "check_vectors.py", self.reference),),
                  r"^(\d+) .*, 0 differences$", "vectors"),
        ]

    def planted_faults(self):
        folder = self.work / "faults"
        return Check("faults planted in the code, each caught by a test",
                     (self.command("rm", "-rf", folder),
                      self.command(sys.executable, "-I", LIBRARY / "tests/plant_faults.py", folder,
                                   **expecting(expected_engine()))),
                     r"^\d+ faults planted, (\d+) caught", "faults")

    def one_wrong_bit(self):
        folder = self.work / "one-wrong-bit"
        return Check("one bit computed wrong, and no wrong signature given",
                     (self.command("rm", "-rf", folder),
                      self.command(sys.executable, "-I", LIBRARY / "tests/one_wrong_bit.py", folder, CC=CLANG)),
                     r"^(\d+) signatures, one wrong bit in each", "signatures")

    def fuzzing(self, title, target):
        corpus = self.work / "corpus"
        return Check(title, (
            *self.build("fuzz", CLANG, "-DBITCOIN2050_SHRINCS_BUILD_FUZZERS=ON", "-DBITCOIN2050_SHRINCS_BUILD_TESTS=OFF"),
            self.command(sys.executable, "-I", LIBRARY / "fuzz/make_seeds.py", corpus),
            self.command(self.work / f"fuzz/fuzz/fuzz_{target}", f"-max_total_time={FUZZING_SECONDS}",
                         "-print_final_stats=1", f"-artifact_prefix={self.work}/", corpus / target),
        ), FUZZED_INPUTS, "inputs")

    def measures(self):
        build = self.build("measures", CLANG, "-DBITCOIN2050_SHRINCS_BUILD_BENCHMARKS=ON",
                           "-DBITCOIN2050_SHRINCS_BUILD_TESTS=OFF")
        return [
            Check("does the time of the signer follow its secret?",
                  (*build, self.command(self.work / "measures/benchmarks/constant_time", TIMING_MEASUREMENTS)),
                  rf"dudect, ({TIMING_MEASUREMENTS}) measurements", "measures", is_measure=run_checks.is_emulated(),
                  shown_pattern=r" \| "),
            Check("speeds", (*build, self.command(self.work / "measures/benchmarks/speed")),
                  r"samples=(\d+)", "samples", is_measure=True, shown_pattern=r"median_ns="),
        ]

    def all(self):
        return [
            *self.suites(),
            self.stack_search("secrets left on the stack or in a register, Clang, five levels", "clang", CLANG, is_quick=True),
            self.stack_search("secrets left on the stack or in a register, GCC, five levels", "gcc", GCC, is_quick=True),
            *self.jobs_on_several_threads(),
            *self.other_processors(),
            self.installed_library("the installed library, from C and C++", "static"),
            self.installed_library("the installed shared library, from C and C++", "shared"),
            *self.comparisons(),
            Check("the tests of this command itself",
                  (self.command(sys.executable, "-B", "-m", "unittest", "discover", "-v", "-s",
                                LIBRARY / "reproduce"),),
                  PASSED_UNIT_TESTS, "tests", is_quick=True),
            Check("each fault to plant finds the text it changes",
                  (self.command(sys.executable, "-I", LIBRARY / "tests/plant_faults.py", "--texts"),),
                  r"^(\d+) faults find", "faults", is_quick=True),
            self.planted_faults(),
            self.one_wrong_bit(),
            self.fuzzing("fuzzing the verifier", "verify"),
            self.fuzzing("fuzzing the state record", "state"),
            *self.measures(),
        ]


def main():
    parser = run_checks.option_parser(__doc__)
    parser.add_argument("--reference", type=pathlib.Path, required=True, help="the folder reproduce/fetch.sh filled")
    parser.add_argument("--known-compilers", action="store_true", help="those of the image: a warning is an error")
    options = parser.parse_args()
    versions = ((CLANG, "--version"), (GCC, "--version"), ("cmake", "--version"), (sys.executable, "--version"))
    return run_checks.main(Lists(options).all(), options, versions)


if __name__ == "__main__":
    sys.exit(main())
