"""Measure the bundled synthetic N03 calls on x64 Windows without MXC."""
import importlib.util
from multiprocessing import get_context
import os
from pathlib import Path
import platform
from shutil import copyfile
from statistics import mean, median
from tempfile import TemporaryDirectory
from time import get_clock_info, perf_counter_ns


ROOT = Path(__file__).resolve().parent
WARM_UP = 32
SAMPLES = 12
CALLS_PER_SAMPLE = 100


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def measure(folder, binary, fixture_digest):
    abi = load_module("benchmark_n03", folder / "tests" / "abi" / "n03_windows.py")
    lib, metadata = abi.load(binary, fixture_digest)
    index, call = lib.awig_n03_index, lib.awig_n03_call
    index.argtypes, index.restype = [abi.PTR, abi.PTR, abi.DWORD], abi.DWORD
    call.argtypes, call.restype = [abi.PTR, abi.QWORD, abi.QWORD], abi.QWORD
    cases = metadata["cases"]
    for name in abi.EXPECTED:
        for _ in range(WARM_UP):
            abi.replay(index, call, name, cases[name])

    averages = {name: [] for name in abi.EXPECTED}
    for _ in range(SAMPLES):
        for name in abi.EXPECTED:
            elapsed = []

            def timed_call(frame, position, frame_length):
                start = perf_counter_ns()
                written = call(frame, position, frame_length)
                duration = perf_counter_ns() - start
                elapsed.append(duration)
                return written

            for _ in range(CALLS_PER_SAMPLE):
                abi.replay(index, timed_call, name, cases[name])
            averages[name].append(mean(elapsed))

    clock = get_clock_info("perf_counter")
    print(f"Windows {platform.version()} {platform.machine()} | Python {platform.python_version()}")
    print(f"CPU: {os.environ.get('PROCESSOR_IDENTIFIER', platform.machine())}")
    print(f"Clock: {clock.implementation}, resolution {clock.resolution * 1e9:g} ns")
    print(f"Per case: {WARM_UP} warm-up calls, {SAMPLES} batches of {CALLS_PER_SAMPLE} measured calls")
    print("Timed: the N03 call through ctypes, including the Windows ABI adapter and any native append/index update")
    print("Outside timing: frame reset and decoding, initial index rebuild, verdict/citation/digest checks and index validation")
    print("Synthetic native call timing only. No MXC transport or disk I/O is measured.")
    print("Case                             median us     min us     max us  (per-batch means)")
    for name, samples in averages.items():
        print(f"{name:32} {median(samples) / 1000:9.3f}  {min(samples) / 1000:9.3f}  {max(samples) / 1000:9.3f}")


def main():
    public_core = load_module("benchmark_public_core", ROOT / "awig_mxc.py")
    public_core.require_windows()
    with TemporaryDirectory(prefix="awig-benchmark-") as temporary:
        folder = Path(temporary).resolve()
        public_core.prepare(folder)
        proof = public_core.snapshot(folder)
        print("PASS bundled native proof: 4 fixtures, 200 decision-grid results and Windows ABI checks", flush=True)

        # Use the existing worker's pinned loader and required artifact layout.
        # Loading in a child lets Windows release the DLL before temp cleanup.
        native = folder / "work" / "benchmark" / "N03" / ("gate-" + "0" * 24)
        native.mkdir(parents=True)
        staged = folder / public_core.DEMO_NATIVE
        binary = native / "awig-n03.dll"
        copyfile(staged / binary.name, binary)
        copyfile(staged / "n03.json", native / "n03.json")
        worker = get_context("spawn").Process(target=measure, args=(folder, binary, proof["packed_fixture_sha256"]))
        worker.start()
        worker.join()
        if worker.exitcode:
            raise SystemExit(f"Native benchmark failed with status {worker.exitcode}")


if __name__ == "__main__":
    main()
