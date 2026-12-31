# Windows Setup Doctor PowerShell module

Run an installed, trusted copy of `windowssetupdoctor.exe` from PowerShell 7.2 or later, or read saved reports without the executable. The module does not modify PATH, install the scanner, or send its reports anywhere.

```powershell
Import-Module ./WindowsSetupDoctor/WindowsSetupDoctor.psd1
$report = Invoke-WindowsSetupDoctor -Workspace .
# Or choose an explicit, trusted installation:
$report = Invoke-WindowsSetupDoctor -Workspace . -Executable 'C:\Tools\windowssetupdoctor.exe'
$report.findings | Format-Table severity,title,fix
Read-WindowsSetupDoctorReport -LiteralPath ./doctor.json
```

When `-Executable` is omitted, the module checks the first 128 PATH entries for
`windowssetupdoctor.exe`. It skips relative paths, network drives, UNC entries, the workspace,
the current folder and their subfolders. Automatic discovery also excludes
links and junctions. If your working folder or installation uses a link, or
if you don't trust every directory on PATH, pass a trusted absolute path.

To validate locally, first use `Test-ModuleManifest ./WindowsSetupDoctor/WindowsSetupDoctor.psd1` and then import the module. Before publishing, run the module against the native CLI on Windows. Gallery publishing requires an authorized publisher and the standard PowerShell Gallery `Publish-Module` process. No credentials are required to run the module.
