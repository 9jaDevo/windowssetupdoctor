# Windows Setup Doctor Python SDK

Read reports produced by the [Windows Setup Doctor](https://github.com/uniqueopensource/windowssetupdoctor) or run a local scanner from Python. This zero-dependency SDK does not download a native executable. It can find an installed copy on the Windows PATH (outside the project), or use the absolute path you pass. For a broken Python setup, use the standalone Windows build instead.

```python
from windows_setup_doctor import load_report, scan

saved = load_report("doctor.json")   # Works on any Python-supported system.
report = scan(".", executable=r"C:\Tools\windowssetupdoctor.exe")
for finding in report["findings"]:
    print(finding["title"], finding["fix"])
```

```text
python -m windows_setup_doctor read doctor.json
windowssetupdoctorpy scan --workspace . --exe C:\Tools\windowssetupdoctor.exe
windowssetupdoctorpy scan --workspace . --timeout 60
windowssetupdoctorpy read doctor.json --text
windowssetupdoctorpy scan --workspace . --exe C:\Tools\windowssetupdoctor.exe --redact --text
```

Scans wait up to 30 seconds by default. Use `--timeout` to set a limit greater than 0 and at most 120 seconds. Fractional seconds are allowed.

Both commands print JSON by default. Use `--text` to print the findings in a readable format, including suggested fixes when available.

Only provide a scanner binary you trust. Reports may contain local paths; review them before sharing.
