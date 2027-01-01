# Rebuild and check the Windows demo artifacts

**Structure**

| Artifact | Corresponding source |
|---|---|
| N03 decision DLL | [Public Seed assembly](awig-seed/src) and [Win64 adapter](build-win64/n03.S), including the [PE linker](build-win64/win64_link.py) and unwind tooling. |
| N05 lifetime DLL | [Win64 bounded lifetime adapter](build-win64/n05.S) using the [Seed reader layout](awig-seed/src/readers.inc). The adapter implements the synthetic lifetime scan. |
| Parent and helper executable | [Win64 C client](host/v01/client.c) using Windows BCrypt. |
| Synthetic test inputs | [Packed native frames](demo/native-frames.json) and four comparison cases in the [demo bundle](demo/inputs.zip). |

**Fact** The vendored Seed files match the public revision exactly. In the Windows adapter, N03 checks the bounds and expected record position of a fixed one-act frame before calling Seed. A mismatched position returns the stale status used by the frozen fixtures. N05 implements the Windows experiment's bounded lifetime reader using Seed's published reader layout.

## Verify a rebuild on x86-64 Linux

**Procedure**

1. Use Python 3 and GCC with GNU binutils on x86-64 Linux. The build uses the public Seed source included here and checks the Win64 binaries and metadata against the supplied demo artifacts. The build tooling uses Debian 13's GCC 14 and binutils 2.44.

   ```sh
   python3 -B build-win64/build.py
   ```

2. The default build checks the bundled C client digest. To recompile the client, install the x86-64 MinGW GCC 14 POSIX toolchain and binutils 2.44 separately and use `--client`.

   ```sh
   python3 -B build-win64/build.py --client
   ```

3. Use `--output verified-win64` to keep verified outputs in a new directory. For the standalone Seed, use Bash, GCC, and GNU binutils on Linux x86-64.

   ```sh
   cd awig-seed
   sha256sum -c SHA256SUMS
   bash build.sh
   ```

**Fact** The standalone Seed build produces a relocatable Linux object. On Windows x64, run `python -I -B awig_mxc.py --demo-core` for N03 and `python -I -B awig_mxc.py --demo-n05` for the full N05 lifetime and launch retirement proof. Both commands use the pinned demo assets. [Windows quick start](QUICKSTART.md)
