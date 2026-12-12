BIONIC SYMBOL MAP
=================

bionic.map.txt is a symbol -> version-node map generated from the Android NDK
stub libraries. It replaces libc.map.txt for this project.

Why the NDK stubs?
------------------
The NDK ships real ELF stubs for each architecture and API level, for example:

  ~/Android/Sdk/ndk/29.0.14206865/toolchains/llvm/prebuilt/
      linux-x86_64/sysroot/usr/lib/aarch64-linux-android/35/
          libc.so
          libm.so
          libdl.so

Those files contain the exported symbols and their .gnu.version definitions.
They are already filtered for the target architecture/API, so they avoid the
manual arch/API handling needed when reading bionic's split text maps
(libc.map.txt, libm.map.txt, libdl.map.txt, ...).

Generating a map
----------------
From this directory, using the newest installed NDK, highest supported API,
arm64, and the default output name:

  ./bin/python gen_bionic_map.py

Explicit example:

  ./bin/python gen_bionic_map.py \
      --ndk ~/Android/Sdk/ndk/29.0.14206865 \
      --api 35 \
      --arch arm64 \
      -o bionic.map.txt

Options:
  --ndk PATH      NDK root. Defaults to ANDROID_NDK_HOME, ANDROID_NDK_ROOT,
                  or the newest NDK under ~/Android/Sdk/ndk.
  --api N         Target API level. Defaults to the highest supported by NDK.
  --arch NAME     arm, arm64, x86, x86_64, or riscv64. Default: arm64.
  --libs LIB ...  Stub libraries to read. Default: libc.so libm.so libdl.so.
  -o PATH         Output file. Default: bionic.map.txt next to this script.

The generated map is specific to one architecture and API level. Regenerate it
when targeting a different architecture or Android version.

Map format
----------
  # arch: arm64
  # api: 35

  [libc.so]
  close LIBC
  posix_spawn_file_actions_addchdir_np LIBC_U

  [libm.so]
  cacosl LIBC_O

  [libdl.so]
  dlopen LIBC

bionic_map.py reads this format:

  from bionic_map import parse, parse_libraries, metadata

  symbols = parse("bionic.map.txt")              # {symbol: version}
  by_library = parse_libraries("bionic.map.txt") # {library: {symbol: version}}
  header = metadata("bionic.map.txt")            # {"arch": ..., "api": ...}

patch-factorio.py and dump.py use bionic.map.txt automatically. dump.py only
looks at libc/libm imports; libdl symbols are included in the map but are not
part of that dump.

Notes
-----
- NDK stubs expose the public NDK ABI. Private/platform-only symbols may be
  absent; use the libc.so from a device system image if you need those.
- libdl.so is separate from libc.so on Android. dlsym/dlopen are exported by
  libdl.so, not libc.so.
- libc.map.txt is the old input and is no longer used by the scripts.
