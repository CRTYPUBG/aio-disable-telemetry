# AIO Disable Telemetry (CRTY DEV)

Windows 10/11 telemetry reducer. Registry policies + services + scheduled tasks (default), optional hosts block.
Every change is backed up to `C:\ProgramData\AIO-Disable-Telemetry\backup.json` and fully reversible.

    AIO-Disable-Telemetry.exe apply [--hosts] [--aggressive] [--no-restore-point]
    AIO-Disable-Telemetry.exe status
    AIO-Disable-Telemetry.exe restore

Never touched: Windows Update, Store, Defender, SmartScreen, sign-in, licensing, Delivery Optimization.
Home/Pro always send minimum "Required" diagnostic data; this tool cannot change that.

## Build
    dotnet publish -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true

## Release hygiene (AV false positives)
1. Build only via GitHub Actions; publish the SHA256 next to the exe.
2. Sign the exe (SignPath Foundation for OSS, or a standard code-signing cert).
3. Submit every release to Microsoft Security Intelligence as a false-positive.
4. No packers, no obfuscation.
