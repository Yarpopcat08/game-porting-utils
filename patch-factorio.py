import lief
import shutil
import sys
import array
from pathlib import Path

from bionic_map import elf_hash, metadata as map_metadata, parse as parse_version_map


LIEF_ARCH_NAMES = {
    lief.ELF.ARCH.ARM: "arm",
    lief.ELF.ARCH.AARCH64: "arm64",
    lief.ELF.ARCH.I386: "x86",
    lief.ELF.ARCH.X86_64: "x86_64",
    lief.ELF.ARCH.RISCV: "riscv64",
}

BIONIC_MAP = Path(__file__).resolve().with_name("bionic.map.txt")


def fail_script():
    print("[!] Patch failed. Your binary was not overwritten, you can safely delete the backup created by this script.")
    sys.exit(1)

def addlibrary(binary, libname):
    binary.add_library(libname)
    print(f"[+] Added library {libname}")

def find_version_requirement(binary, *names):
    for requirement in binary.symbols_version_requirement:
        if requirement.name in names:
            return requirement
    return None


def replace_glibc_versions(binary):
    """Replace GLIBC_* symbol versions with the bionic LIBC_* equivalents."""
    if not BIONIC_MAP.is_file():
        print(f"[!] Warning: {BIONIC_MAP} not found, skipping version remapping")
        return

    arch = LIEF_ARCH_NAMES.get(binary.header.machine_type)
    if arch is None:
        print("[!] Warning: unsupported architecture, skipping version remapping")
        return

    map_arch = map_metadata(BIONIC_MAP).get("arch")
    if map_arch and map_arch != arch:
        print(
            f"[!] Warning: {BIONIC_MAP.name} was generated for {map_arch}, "
            f"but the binary is {arch}; skipping version remapping"
        )
        return

    version_map = parse_version_map(BIONIC_MAP)

    libc_req = find_version_requirement(binary, "libc.so.6", "libc.so")
    libm_req = find_version_requirement(binary, "libm.so.6", "libm.so")
    resolv_req = find_version_requirement(binary, "libresolv.so.2", "libc.so")

    version_indexes = {}
    for req in (libc_req, libm_req, resolv_req):
        if req is not None:
            version_indexes[req.name] = {
                aux.other for aux in req.get_auxiliary_symbols()
            }

    libc_indexes = version_indexes.get(libc_req.name, set()) if libc_req else set()
    libm_indexes = version_indexes.get(libm_req.name, set()) if libm_req else set()
    resolv_indexes = (
        version_indexes.get(resolv_req.name, set()) if resolv_req else set()
    )

    # Decide the new version for every imported symbol before touching the tables.
    remap = []  # (symbol, requirement, new version name)
    shim_symbols = []
    unmapped = set()
    for symbol in binary.dynamic_symbols:
        version = symbol.symbol_version
        if version is None or not version.has_auxiliary_version:
            continue

        index = version.value
        if index in resolv_indexes:
            shim_symbols.append(symbol)
        elif index in libc_indexes:
            target = version_map.get(symbol.name)
            if target is None:
                unmapped.add(symbol.name)
                target = "LIBC"
            remap.append((symbol, libc_req, target))
        elif index in libm_indexes:
            # libm symbols are in bionic.map.txt; fall back to base LIBC if a
            # symbol is missing from the generated map.
            remap.append((symbol, libm_req, version_map.get(symbol.name, "LIBC")))

    # Reuse version indexes from 2 upwards, never colliding with definitions.
    used_indexes = {1}
    used_indexes.update(definition.ndx for definition in binary.symbols_version_definition)
    next_index = 2

    # libresolv_shim.so exports unversioned symbols, so only drop versions from
    # the functions that are actually imported from libresolv.
    for symbol in shim_symbols:
        symbol.symbol_version.as_global()
    if shim_symbols:
        print(f"[+] Removed versions from {len(shim_symbols)} libresolv symbols")

    if resolv_req is not None:
        binary.remove_version_requirement(resolv_req.name)

    # All symbols that used the old GLIBC_* entries have been handled above, so
    # the stale requirements can be removed safely.
    for req in (libc_req, libm_req):
        if req is None:
            continue
        for aux in list(req.get_auxiliary_symbols()):
            req.remove_aux_requirement(aux)

    new_aux = {}
    for symbol, req, target in remap:
        key = (req.name, target)
        aux = new_aux.get(key)
        if aux is None:
            while next_index in used_indexes:
                next_index += 1
            aux = lief.ELF.SymbolVersionAuxRequirement()
            aux.name = target
            aux.hash = elf_hash(target)
            aux.other = next_index
            used_indexes.add(next_index)
            next_index += 1
            req.add_auxiliary_requirement(aux)
            new_aux[key] = aux
        symbol.symbol_version.symbol_version_auxiliary = aux

    if libc_req is not None:
        libc_req.name = "libc.so"
    if libm_req is not None:
        libm_req.name = "libm.so"

    print(f"[+] Remapped versions for {len(remap)} libc/libm symbols")
    if unmapped:
        print(
            f"[i] {len(unmapped)} symbol(s) not listed in {BIONIC_MAP.name}, "
            "defaulted to LIBC"
        )


factorio_bin = Path("factorio")
if not factorio_bin.is_file():
    print("[*] Factorio bin not found")
    fail_script()

try:
    shutil.copy(factorio_bin, factorio_bin.with_suffix(".bak"))
except OSError as e:
    print(f"[i] Backup failed: {e}")
    fail_script()

binary = lief.ELF.parse(factorio_bin)
if binary is None:
    print("[i] Failed to parse ELF binary")
    fail_script()

libraries = {"libc.so.6": "libc.so", "libm.so.6": "libm.so", "libresolv.so.2": "libbionicextras.so"}
for lib1, lib2 in libraries.items():
    lib = binary.get_library(lib1) 
    if lib is not None:
        lib.name = lib2
        print(f"[+] Renamed {lib1} -> {lib2}")
    else:
        print(f"[!] Warning: {lib1} not found in binary")

addlibrary(binary, "libdl.so")

replace_glibc_versions(binary)

if binary.get_library("libsteam_api.so") is not None:
    print("[!] libsteam_api.so is present in the binary, you will have to use a steam emulator or patch it out!")




if binary.has(lief.ELF.Segment.TYPE.TLS):
    tls_segment = binary.get(lief.ELF.Segment.TYPE.TLS)
    print(f"[i] Original alignment: {tls_segment.alignment}, VA: {hex(tls_segment.virtual_address)}")
    new_align = 0x40
    # Key: align the virtual address down to a multiple of new_align
    original_va = tls_segment.virtual_address
    aligned_va = original_va & ~(new_align - 1)  # align down; if aligning up, use (va + align - 1) & ~(align - 1)
    
    tls_segment.alignment = new_align
    tls_segment.virtual_address = aligned_va
    print(f"[+] New alignment: {tls_segment.alignment}, VA: {hex(tls_segment.virtual_address)}")
else:
    print("[!] No PT_TLS segment found.")
    fail_script()


if binary.interpreter is not None:
    print(f"[i] Interpreter found: {binary.interpreter}")
    binary.interpreter = "/system/bin/linker64"
    print(f"[+] New interpreter set to {binary.interpreter}")
else:
    print("[!] Interpreter not found! Your binary might be corrupt.")
    fail_script()

binary.write("factorio.new")
print("[+] Written successfully.")