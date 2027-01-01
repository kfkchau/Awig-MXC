# Awig-MXC 0.1 on Windows x64

**Fact** The [Windows setup guide](INSTALL.md) covers download, prerequisites, and your first run.

**Concept** When an assistant can read a document, should the helper it starts have the same permission? Awig-MXC is a command-line experiment for Windows. In the trial, the host allows the parent to use a simulated document and refuses the helper, even though both run under the same Windows account. The trial shares no user files.

**Fact** Awig Seed supplies the decision engine. Microsoft MXC lets you run the programs in a Windows container with specified access rules.

## Run the first checks

**Procedure**

1. Open Command Prompt in this folder with x64 Python 3.13 available as `python`.

   ```cmd
   python -I -B awig_mxc.py --check --demo
   python -I -B awig_mxc.py --demo-core
   ```

2. Put PowerShell 7.4 or newer on your path as `pwsh`. Run the authenticated parent-and-helper trial.

   ```cmd
   python -I -B awig_mxc.py --demo
   ```

3. Use the [trial guide](TRIALS.md) to repeat the workloads with Microsoft MXC v1.3.0 on a compatible Windows host.

**Fact** The native proof checks four known cases and two 100-decision grids. The parent-and-helper trial checks identity, request order, authenticated replies, a grant and its withdrawal.

## Explore the release

**Structure**

| Task | Where to look |
|---|---|
| Check the release and run the host tests | [Quick start](QUICKSTART.md) |
| See the decisions and run with MXC | [Windows trials](TRIALS.md) |
| Understand the roles and permission changes | [What is Awig?](WHAT-IS-AWIG.md) |
| Rebuild the demo artifacts | [Win64 build](WIN64-BUILD.md) |
| Time the native fixture on your host | `python -I -B benchmark.py` |
| Understand the evidence and trust assumptions | [Limits of the preview](LIMITATIONS.md) |

**Fact** The release bundles the [public Awig Seed](awig-seed/README.md) at commit `94fa66065393498b3996cb6f25c6bdcdb73759dd`, the Windows integration source, and the checked [demo inputs](demo/README.md). Awig-MXC and Awig Seed ship with their GPLv3 notices and source. Microsoft distributes the optional executor separately. [Awig-MXC license](LICENSE) · [Awig Seed license](awig-seed/LICENSE)

**Fact** The public Seed files are bundled unchanged. The Windows integration adds the fixed one-act frame freshness check in the N03 adapter and the bounded synthetic lifetime reader in the N05 adapter. [Win64 build and source](WIN64-BUILD.md)
