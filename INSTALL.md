# Set up Awig-MXC 0.1 Release 1 on Windows x64

**Fact** Awig-MXC runs from an extracted folder. The demos use sample data and need no Git, compiler, Python packages, Awig account, or password. Check **Settings → System → About → System type** for a 64-bit operating system and an x64-based processor. [Microsoft's Windows architecture guide](https://support.microsoft.com/en-au/windows/experience/compatibility/32-bit-and-64-bit-windows-frequently-asked-questions)

## 1. Get and extract the release

**Procedure**

1. Use the ZIP provided by the project maintainer. If the project is on GitHub, open its **Releases** page and select the ZIP for **Awig-MXC 0.1 (Release 1)** when available. If the maintainer points you to a repository branch or tag containing this release, select it and choose **Code → Download ZIP**. [GitHub's download guide](https://docs.github.com/en/repositories/working-with-files/using-files/downloading-source-code-archives)
2. In File Explorer, right-click the ZIP, choose **Extract All**, and pick a folder you can write to. Open the extracted folder and any folder nested inside it until you see `awig_mxc.py` next to `README.md` and `demo`. Keep those files and folders together. [Microsoft's ZIP extraction guide](https://support.microsoft.com/en-gb/windows/experience/storage-filemanagement/zip-and-unzip-files)

## 2. Get Python and PowerShell

**Procedure**

1. Open **Command Prompt** from Start. If `winget --version` prints a version, run the install commands for the software you need. All the demos use x64 Python 3.13. The parent-and-helper demo and the temporary MXC launcher also use PowerShell 7.4 or newer.

   ```cmd
   winget install --id Python.Python.3.13 --exact --source winget --architecture x64
   winget install --id Microsoft.PowerShell --exact --source winget
   ```

   [Microsoft's WinGet install options](https://learn.microsoft.com/en-us/windows/package-manager/winget/install) · [Python 3.13 WinGet package](https://github.com/microsoft/winget-pkgs/tree/master/manifests/p/Python/Python/3/13) · [Microsoft's PowerShell guide](https://learn.microsoft.com/en-us/powershell/scripting/install/install-powershell-on-windows)

2. If WinGet is unavailable, pick a supported **Python 3.13** release on the official downloads page and choose **Windows installer (64-bit)**. On the installer's first screen, select the option to add Python to PATH, then choose **Install Now**. For PowerShell, follow Microsoft's **Install the MSI package** instructions for Windows x64, including the PATH option if shown. You can also use the stable **MSIX package** from the same guide. [Python for Windows downloads](https://www.python.org/downloads/windows/) · [Python 3.13 installer guide](https://docs.python.org/3.13/using/windows.html#installation-steps) · [Microsoft's PowerShell installers](https://learn.microsoft.com/en-us/powershell/scripting/install/install-powershell-on-windows)
3. Close Command Prompt and open a new one from Start so it picks up PATH changes. Run the first two lines to confirm Python. Run the last two if you're using PowerShell.

   ```cmd
   where python
   python -c "import struct, sys, sysconfig; print(sys.version.split()[0], struct.calcsize('P') * 8, sysconfig.get_platform()); print(sys.executable)"
   where pwsh
   pwsh -NoProfile -Command "$PSVersionTable.PSVersion.ToString()"
   ```

   The Python check should show `3.13.x 64 win-amd64` and the path of the Python you installed. The PowerShell check should show version 7.4 or newer. Check the full paths if you have multiple versions. The built-in Windows PowerShell 5.1 command is `powershell.exe`. The parent-and-helper trial looks for `pwsh.exe`. [Microsoft's PowerShell guide](https://learn.microsoft.com/en-us/powershell/scripting/install/install-powershell-on-windows)

## 3. Run the demos from the extracted folder

**Procedure**

1. In File Explorer, go to the folder that contains `awig_mxc.py`. Click the **address bar**, type `cmd`, and press **Enter**. If Command Prompt is already open, use your actual folder path in place of this example. Keep the quotes. [Microsoft's directory command reference](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/cd)

   ```cmd
   cd /d "C:\Users\Alex\Downloads\Awig MXC\release-1-v01"
   dir awig_mxc.py
   ```

2. Verify the bundled inputs, then run the native proof.

   ```cmd
   python -I -B awig_mxc.py --check --demo
   python -I -B awig_mxc.py --demo-core
   ```

   Expect `"demo": "digest verified"` and `"windows_x64": true` from the check. The proof prints `PASS native core, 4 fixtures and 200 decisions` followed by a receipt hash.

3. With `pwsh` on PATH, run the parent-and-helper demo from the same Command Prompt.

   ```cmd
   python -I -B awig_mxc.py --demo
   ```

   Wait for the prompt to return. Expect an `awig.authenticated-clients/2` JSON report with one `direct` observation, four authenticated operations and four verified replies. To save a copy, add `--output authenticated.json` and use a filename that doesn't already exist. [The complete trial results](TRIALS.md)

## 4. Try MXC or the benchmark

**Procedure**

1. To compare the same parent-and-helper trial with and without Microsoft MXC, run this in Command Prompt with an internet connection.

   ```cmd
   pwsh -NoProfile -File .\Invoke-AwigMxc.ps1 -Demo -TemporaryMxc
   ```

   The launcher fetches the required MXC v1.3.0 executor from Microsoft's release, checks its exact SHA-256 and Microsoft signature, and tests whether Windows supports the required native container mode. It removes the temporary executor afterward. Expect `direct` and `mxc` observations. See the [trial guide](TRIALS.md) to use a Microsoft executor you've already downloaded or run the continuity trial.
2. To time the four native fixtures locally, run `python -I -B benchmark.py`. For the offline host tests, see the [quick start](QUICKSTART.md).

## If a command fails

**Fact**

| What you see | What to check |
|---|---|
| `python` opens the Store, is missing, or runs the wrong version | Reopen Command Prompt and check `where python`. Use the quoted full path to your installed Python executable in place of `python`. If the **App Installer** Python shortcut is taking you to the Store, turn off that shortcut in **Manage app execution aliases**. [Microsoft's Python troubleshooting](https://learn.microsoft.com/en-us/windows/dev-environment/python#frequently-asked-questions) |
| `pwsh` is missing or too old | Reopen Command Prompt and check `where pwsh` and its version. Repair or install PowerShell 7.4 or newer so the shell can find it on PATH. |
| The script or bundled input is missing, or a digest differs | Run `dir awig_mxc.py` from Command Prompt. Check that the ZIP was fully extracted and you are in the right folder. If needed, get a fresh copy of the intended release. |
| The parent-and-helper trial cannot access Restart Manager or times out | Use a normal Windows desktop session and retry from Command Prompt. If it still fails, keep the error text for the maintainer. The native proof runs separately. |
| The MXC fetch, signature, policy, or backend check fails | If the temporary download fails, check the connection or use the manual executor instructions in the [trial guide](TRIALS.md). A signature, policy, or native backend failure stops the optional trial. Keep the checks and Windows policies in place. |

## Remove the release

**Procedure**

1. Close the demo, move any saved reports you want to keep, then delete the extracted Awig-MXC folder and ZIP. Delete any saved reports or manually downloaded MXC files kept elsewhere if you no longer need them.
2. Leave shared Python and PowerShell installations in place if you use them elsewhere. If you installed either solely for this demo and no longer need it, remove it through **Settings → Apps → Installed apps**. [Microsoft's uninstall guide](https://support.microsoft.com/en-us/windows/apps/uninstall-or-remove-apps-and-programs-in-windows)
