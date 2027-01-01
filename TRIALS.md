# Run the Windows trials directly and with MXC

## Check the direct results

**Procedure**

1. On Windows x64 with x64 Python 3.13, run the bundled native proof and the authenticated trial. The authenticated trial also needs PowerShell 7.4 or newer on your path.

   ```powershell
   python -I -B awig_mxc.py --demo-core
   python -I -B awig_mxc.py --demo
   ```

2. The native proof finishes with `PASS native core, 4 fixtures and 200 decisions`. The authenticated trial emits `awig.authenticated-clients/2` with one `direct` observation, four authenticated operations, four verified replies, reopened grant and withdrawal revisions, and a retired job.
3. Add `--output authenticated.json` to the authenticated command to save its report at a new path.

## Repeat with Microsoft MXC v1.3.0

**Procedure**

1. Extract `x64/wxc-exec.exe` from [Microsoft's MXC v1.3.0 release](https://github.com/microsoft/mxc/releases/tag/v1.3.0). The [dependency lock](dependencies.lock.json) identifies the exact executor. The host requires a valid Microsoft Authenticode signature and an eligible native ProcessContainer backend.
2. Set the full path and run the paired authenticated trial and contained continuity trial.

   ```powershell
   $executor = 'C:\path\to\wxc-exec.exe'
   python -I -B awig_mxc.py --demo --executor $executor
   python -I -B awig_mxc.py --demo-core --executor $executor
   ```

3. The authenticated report should have `direct` and `mxc` observations with the same six expected outcomes. The continuity trial checks delivery, cleanup, and journal reopen and returns six results in an `awig.continuity/2` report. It tests three source histories, each with and without a reply file open during cleanup.
4. In PowerShell 7.4 or newer, you can instead fetch the pinned executor from the Microsoft release into a temporary location. The launcher verifies the same executable and removes it after the trial.

   ```powershell
   ./Invoke-AwigMxc.ps1 -Demo -TemporaryMxc
   ./Invoke-AwigMxc.ps1 -DemoCore -TemporaryMxc
   ```

> **NOTE** The MXC trial stops if the host fails the native backend probe. The direct trials remain available on Windows x64.
