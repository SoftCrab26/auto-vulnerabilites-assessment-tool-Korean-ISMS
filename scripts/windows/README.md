# Windows Server Vulnerability Assessment (W-01 ~ W-64)

The checks implement the Windows Server items in
`guide/주통기/주통기_windows.md`. Every `checkWxx.go` owns both the PowerShell
commands needed for that item and its Go evaluation. PowerShell collects and
formats evidence; it does not decide whether the host is compliant. Windows
services are the only shared inventory and are collected once before W-01 ~
W-64 run. The shared engine otherwise only executes PowerShell and provides
small, pure parsing helpers.

Each result keeps the fields separate:

- `RawConfig`: all evidence collected for that item.
- `ProcessedConfig`: a short summary of the evidence and decision.
- `VulnerableConfig`: only the concrete values or lines that failed the rule;
  it is empty for non-vulnerable results.

- `StatusGood`: the collected setting meets the guide criterion.
- `StatusVulnerable`: the collected setting fails the guide criterion.
- `StatusInterview`: business necessity, an external service configuration, or an
  up-to-date vendor state must be confirmed by an operator.
- `StatusNotApplicable`: the legacy feature does not apply to this OS or role.
- `StatusError`: evidence collection could not be completed.

Run the binary on a Windows host with PowerShell available. Results are written
to `windows-assessment.json`.
