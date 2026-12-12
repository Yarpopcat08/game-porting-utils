#!/usr/bin/env python3
"""Dump libc/libm symbols that are missing from bionic.map.txt.

Usage:
    python dump.py mybinary symbols.txt [--map bionic.map.txt]

Only imports provided by libc.so / libm.so are considered. Symbols imported
from other libraries (libresolv, libdl, Steam, C++ ABI, ...) are ignored.
"""

import argparse
import sys
from pathlib import Path

import lief

from bionic_map import metadata as map_metadata, parse as parse_version_map


LIEF_ARCH_NAMES = {
    lief.ELF.ARCH.ARM: "arm",
    lief.ELF.ARCH.AARCH64: "arm64",
    lief.ELF.ARCH.I386: "x86",
    lief.ELF.ARCH.X86_64: "x86_64",
    lief.ELF.ARCH.RISCV: "riscv64",
}

LIBC_NAMES = ("libc.so", "libc.so.6")
LIBM_NAMES = ("libm.so", "libm.so.6")

DEFAULT_MAP = Path(__file__).resolve().with_name("bionic.map.txt")


def version_indexes(binary, names):
    indexes = set()
    for requirement in binary.symbols_version_requirement:
        if requirement.name in names:
            indexes.update(aux.other for aux in requirement.get_auxiliary_symbols())
    return indexes


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Dump libc/libm symbols that are not mapped in bionic.map.txt."
    )
    parser.add_argument("binary", help="ELF binary to inspect")
    parser.add_argument("output", help="file to write the symbol list to")
    parser.add_argument(
        "--map",
        dest="map_path",
        type=Path,
        default=DEFAULT_MAP,
        help=f"version map to use (default: {DEFAULT_MAP.name})",
    )
    args = parser.parse_args(argv)

    if not args.map_path.is_file():
        print(f"[!] Map file not found: {args.map_path}", file=sys.stderr)
        return 1

    binary = lief.ELF.parse(args.binary)
    if binary is None:
        print(f"[!] Failed to parse ELF binary: {args.binary}", file=sys.stderr)
        return 1

    arch = LIEF_ARCH_NAMES.get(binary.header.machine_type)
    if arch is None:
        print(
            f"[!] Unsupported architecture: {binary.header.machine_type}",
            file=sys.stderr,
        )
        return 1

    map_arch = map_metadata(args.map_path).get("arch")
    if map_arch and map_arch != arch:
        print(
            f"[!] {args.map_path.name} was generated for {map_arch}, "
            f"but the binary is {arch}",
            file=sys.stderr,
        )
        return 1

    version_map = parse_version_map(args.map_path)
    relevant_indexes = version_indexes(binary, LIBC_NAMES) | version_indexes(
        binary, LIBM_NAMES
    )
    if not relevant_indexes:
        print(
            "[!] No libc.so/libm.so version requirements found in the binary",
            file=sys.stderr,
        )
        return 1

    unmapped = set()
    for symbol in binary.dynamic_symbols:
        version = symbol.symbol_version
        if (
            not symbol.imported
            or not symbol.name
            or version is None
            or not version.has_auxiliary_version
            or version.value not in relevant_indexes
            or symbol.name in version_map
        ):
            continue
        unmapped.add(symbol.name)

    output = Path(args.output)
    output.write_text("".join(f"{name}\n" for name in sorted(unmapped)))
    print(f"[+] Wrote {len(unmapped)} unmapped libc/libm symbol(s) to {output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
