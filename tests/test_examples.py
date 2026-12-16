import os
import subprocess
import sys
from pathlib import Path
import pytest
import tempfile
import shutil
import openfhe as fhe

pytestmark = pytest.mark.skipif(fhe.get_native_int() == 32, reason="Doesn't work for NATIVE_INT=32")

EXAMPLES_SCRIPTS_PATH = os.path.join(Path(__file__).parent.parent, "examples", "pke")

# 128-bit CKKS rejects the COMPOSITESCALING* and FLEXIBLE* scaling techniques these
# examples demonstrate (their C++ counterparts have no 128-bit variant either),
# so they only run on 64-bit builds.
EXAMPLES_UNSUPPORTED_ON_128 = {
    "iterative-ckks-bootstrapping-composite-scaling.py",
    "simple-ckks-bootstrapping-composite-scaling.py",
    "simple-real-numbers-composite-scaling.py",
    "polynomial-evaluation-high-precision-composite-scaling.py",
    "simple-composite-scaling-manual.py",
    "functional-bootstrapping-ckks.py",
    "FE-functional-bootstrapping-ckks.py",
}

# Examples that write large files to the temp directory, with the free space in GB
# they need there for NATIVE_SIZE=64 and NATIVE_SIZE=128 (measured peak usage plus
# some margin). A 128-bit integer is serialized as two 64-bit words, so the same
# keys take 2x the space in binary and about 3.6x in JSON.
EXAMPLES_DISK_SPACE_GB = {
    "boolean-serial-json-dynamic-large-precision.py": {64: 5},
    "boolean-serial-binary-dynamic-large-precision.py": {64: 1, 128: 2},
}

# Examples that need too much disk space on 128-bit builds to run on CI. This one
# writes about 13.4 GB of JSON keys there. Its binary counterpart and
# boolean-serial-json.py still cover large-precision keys and JSON on 128-bit.
EXAMPLES_TOO_LARGE_ON_128 = {
    "boolean-serial-json-dynamic-large-precision.py",
}


def check_free_disk_space(raw_modulename):
    """
    Fail early when the temp directory is too small for the example. OpenFHE does
    not report a failed write, so a full disk would otherwise show up later as a
    confusing deserialization error.
    """
    required_gb = EXAMPLES_DISK_SPACE_GB.get(raw_modulename, {}).get(fhe.get_native_int())
    if required_gb is None:
        return
    tmp_dir = tempfile.gettempdir()
    free_gb = shutil.disk_usage(tmp_dir).free / 2**30
    if free_gb < required_gb:
        pytest.fail(f"{raw_modulename} needs {required_gb} GB of free space in {tmp_dir}, "
                    f"but only {free_gb:.1f} GB is available", pytrace=False)


def run_example(scripts_path, raw_modulename, require_main):
    """
    Run one example in its own interpreter so the memory it allocates is
    returned to the OS when the example finishes. The binfhe examples keep
    their cryptocontexts and bootstrapping keys in module-level globals
    (~1-2.5 GB each); running every example inside the pytest process
    accumulates tens of GB and gets pytest OOM-killed on CI.
    """
    if fhe.get_native_int() == 128 and raw_modulename in EXAMPLES_UNSUPPORTED_ON_128:
        pytest.skip("this example's scaling technique is not supported for NATIVE_SIZE=128")
    if fhe.get_native_int() == 128 and raw_modulename in EXAMPLES_TOO_LARGE_ON_128:
        pytest.skip("this example needs too much disk space for NATIVE_SIZE=128")
    check_free_disk_space(raw_modulename)
    with tempfile.TemporaryDirectory() as td:
        os.mkdir(os.path.join(td, "demoData"))
        modulename_py = os.path.basename(raw_modulename).replace("-", "_")
        shutil.copyfile(
            os.path.join(scripts_path, raw_modulename),
            os.path.join(td, modulename_py),
        )
        modulename = modulename_py.split(".")[0]
        print(f"-*- running module {modulename} -*-")
        if require_main:
            # pke examples must define main() and must not run at import time
            code = f"import {modulename}; {modulename}.main()"
        else:
            # most binfhe examples run at import time; the serialization ones define main()
            code = f"import {modulename}; getattr({modulename}, 'main', lambda: None)()"
        env = dict(os.environ)
        env["PYTHONPATH"] = td + os.pathsep + env.get("PYTHONPATH", "")
        # timeout so a hung example fails the test instead of stalling CI indefinitely
        subprocess.run([sys.executable, "-c", code], cwd=td, env=env, check=True, timeout=600)


@pytest.mark.parametrize(
    "raw_modulename",
    [
        "simple-ckks-bootstrapping.py",
        "simple-integers-serial-bgvrns.py",
        "function-evaluation.py",
        "advanced-real-numbers-128.py",
        "simple-integers-bgvrns.py",
        "simple-integers-serial.py",
        "polynomial-evaluation.py",
        "scheme-switching.py",
        "tckks-interactive-mp-bootstrapping.py",
        "advanced-real-numbers.py",
        "threshold-fhe-5p.py",
        "simple-integers.py",
        "simple-real-numbers-serial.py",
        "iterative-ckks-bootstrapping.py",
        "tckks-interactive-mp-bootstrapping-Chebyshev.py",
        "simple-real-numbers.py",
        "threshold-fhe.py",
        "pre-buffer.py",
        "advanced-ckks-bootstrapping.py",
        "ckks-noise-flooding.py",
        "depth-bfvrns.py",
        "depth-bfvrns-behz.py",
        "depth-bgvrns.py",
        "inner-product.py",
        "interactive-bootstrapping.py",
        "iterative-ckks-bootstrapping-composite-scaling.py",
        "linearwsum-evaluation.py",
        "pre-hra-secure.py",
        "rotation.py",
        "simple-ckks-bootstrapping-composite-scaling.py",
        "simple-complex-numbers.py",
        "simple-real-numbers-composite-scaling.py",
        "ckks-bootstrap-keys-serial.py",
        "ckks-release-memory.py",
        "scheme-switching-serial.py",
        "polynomial-evaluation-high-precision-composite-scaling.py",
        "simple-composite-scaling-manual.py",
    ],
)
def test_run_scripts(raw_modulename):
    run_example(EXAMPLES_SCRIPTS_PATH, raw_modulename, require_main=True)


# The functional bootstrapping examples take too long for the regular CI runs,
# so functional-bootstrapping-ckks uses the regular `long` marker (--run-long or
# --run-all). FE-functional-bootstrapping-ckks additionally needs more than 16 GB
# of RAM (ring dimension 2^16 with 2^15 slots) and gets OOM-killed on smaller
# hosts, so it stays behind an explicit environment variable instead of a marker:
# --run-all must not take down the machine.
@pytest.mark.parametrize(
    "raw_modulename",
    [
        pytest.param("functional-bootstrapping-ckks.py", marks=pytest.mark.long),
        pytest.param(
            "FE-functional-bootstrapping-ckks.py",
            marks=pytest.mark.skipif(
                not os.environ.get("RUN_HIGH_MEMORY_EXAMPLES"),
                reason="needs more than 16 GB of RAM; set RUN_HIGH_MEMORY_EXAMPLES=1 to run",
            ),
        ),
    ],
)
def test_run_slow_scripts(raw_modulename):
    run_example(EXAMPLES_SCRIPTS_PATH, raw_modulename, require_main=True)


BINFHE_EXAMPLES_SCRIPTS_PATH = os.path.join(Path(__file__).parent.parent, "examples", "binfhe")


@pytest.mark.parametrize(
    "raw_modulename",
    [
        "boolean.py",
        "boolean-ap.py",
        "boolean-lmkcdey.py",
        "boolean-multi-input.py",
        "boolean-serial-binary.py",
        "boolean-serial-binary-dynamic-large-precision.py",
        "boolean-serial-json.py",
        "boolean-serial-json-dynamic-large-precision.py",
        "boolean-truth-tables.py",
        "eval-decomp.py",
        "eval-flooring.py",
        "eval-function.py",
        "eval-sign.py",
        "pke/boolean-pke.py",
        "pke/boolean-ap-pke.py",
        "pke/boolean-serial-binary-pke.py",
        "pke/boolean-serial-json-pke.py",
        "pke/boolean-truth-tables-pke.py",
        "pke/eval-flooring-pke.py",
        "pke/eval-function-pke.py",
    ],
)
def test_run_binfhe_scripts(raw_modulename):
    run_example(BINFHE_EXAMPLES_SCRIPTS_PATH, raw_modulename, require_main=False)


def _parametrized_example_names(test_function):
    for mark in test_function.pytestmark:
        if mark.name == "parametrize" and mark.args[0] == "raw_modulename":
            # entries are either plain strings or pytest.param(...) wrappers
            return {p.values[0] if hasattr(p, "values") else p for p in mark.args[1]}
    raise AssertionError(f"{test_function.__name__} has no raw_modulename parametrization")


def test_example_inventory_is_complete():
    pke_examples = {
        path.relative_to(EXAMPLES_SCRIPTS_PATH).as_posix()
        for path in Path(EXAMPLES_SCRIPTS_PATH).rglob("*.py")
    }
    tested_pke_examples = _parametrized_example_names(test_run_scripts)
    tested_pke_examples |= _parametrized_example_names(test_run_slow_scripts)
    assert tested_pke_examples == pke_examples

    binfhe_examples = {
        path.relative_to(BINFHE_EXAMPLES_SCRIPTS_PATH).as_posix()
        for path in Path(BINFHE_EXAMPLES_SCRIPTS_PATH).rglob("*.py")
    }
    assert _parametrized_example_names(test_run_binfhe_scripts) == binfhe_examples
