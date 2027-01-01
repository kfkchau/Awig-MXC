# Check and run the release on Windows x64

**Fact** Start with the [Windows setup guide](INSTALL.md) if you still need to download or set up Awig-MXC.

## Check the bundled inputs

**Procedure**

1. Open Command Prompt in the folder containing `awig_mxc.py`. Use x64 Python 3.13. The direct and MXC parent-and-helper trials also invoke `pwsh` for process lineage. Use PowerShell 7.4 or newer on your path.
2. Check the version, bundle, and test suite. These commands use the standard library and run offline.

   ```cmd
   python -I -B awig_mxc.py --version
   python -I -B awig_mxc.py --check --demo
   python -I -B -m unittest discover -s tests
   ```

3. Expect `Awig-MXC 0.1 (Release 1)`, `"demo": "digest verified"`, and `OK` from the tests. The dependency report also shows the running interpreter, whether it is Windows x64, the bundled Seed revision, and the status of the optional MXC executor.

## Run and measure the native work

**Procedure**

1. Run the native proof. Expect `PASS native core, 4 fixtures and 200 decisions` followed by a receipt hash.

   ```cmd
   python -I -B awig_mxc.py --demo-core
   ```

2. Run the lifetime proof. Expect 132 N05 lifetime comparisons, Windows unwind checks, and 15 launch and retirement requests across five disposable children.

   ```cmd
   python -I -B awig_mxc.py --demo-n05
   ```

3. Run the parent-and-helper trial. Expect an `awig.authenticated-clients/2` JSON report with a `direct` observation.

   ```cmd
   python -I -B awig_mxc.py --demo
   ```

4. Time the four native fixtures on this host.

   ```cmd
   python -I -B benchmark.py
   ```

**Fact** The benchmark checks the same native proof before timing the Windows ABI calls. It excludes frame reset and validation, container launch, and disk I/O. See the [trial guide](TRIALS.md) for the expected report and MXC commands.

> **TIP** If `python` opens the Microsoft Store, use the full path to your installed x64 Python executable.

> **NOTE** The authenticated trial uses Windows Restart Manager to verify the test processes. Run it from a Windows terminal with access to Restart Manager.
