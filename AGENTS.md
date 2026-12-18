# Sillguard development

- This is a private Windows x64 configuration tool. Windows enforces permissions and network decisions. Keep proposed, applied and observed results distinct.
- Build with the .NET 10 SDK. Run `scripts\verify.ps1` from PowerShell. Read [the lab guide](docs/testing.md) before turning on optional tests.
- Only test process restrictions against the native fixtures built in this repository. Use synthetic data, unique profiles, temporary stores and local endpoints. Never capture live inventory or session URLs in screenshots, commits, logs or issue reports.
- Keep the editor unprivileged and loopback-only. Never let the browser apply policies or start managed targets. Unsupported grants must block an enforce revision.
- Network preflight must abort its transaction. The separate windows-lab project owns persistent Windows configuration. Run live SCM or persistent WFP tests only against dedicated fixtures in a disposable VM.
- Review the release checklist in [the lab guide](docs/testing.md) before tagging a private prerelease.
