#!/usr/bin/env python3
"""Run thread-scan.c on x86_64 Linux using a configured Darling build tree."""

import json
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile


def main(build, name):
    commands = json.loads((build / "compile_commands.json").read_text())
    entry = next(row for row in commands if row["file"].endswith("/impl/mach_sq.c")
                 and "-DVARIANT_DYLD" not in row["command"])
    queue = next(Path(row["file"]) for row in commands
                 if row["file"].endswith("/darlingserver/sq/mach-sq.c"))
    test = Path(__file__).resolve().with_name(name)
    flags = shlex.split(entry["command"])
    # Parse the real Darwin headers and MIG types with the production flags.
    # Only the test's integer/pointer ABI crosses into the native test driver.
    with tempfile.TemporaryDirectory(dir=build) as directory:
        ir = Path(directory) / "scan.ll"
        binary = Path(directory) / "test"
        subprocess.run(flags[:flags.index("-o")] + ["-S", "-emit-llvm", "-o", ir, test],
                       cwd=entry["directory"], check=True)
        subprocess.run([flags[0], "-O2", "-ffunction-sections", "-fdata-sections",
                        "-Wl,--gc-sections", "-Wno-override-module", "-DNATIVE_DRIVER", "-D_GNU_SOURCE",
                        "-I", queue.parents[1] / "include", queue, ir, test, "-o", binary],
                       check=True)
        subprocess.run([binary], check=True)


if __name__ == "__main__":
    for name in ("thread-scan.c", "boot-workers.c", "rpc-interleave.c"):
        main(Path(sys.argv[1]).resolve(), name)
        print("PASS", name)
