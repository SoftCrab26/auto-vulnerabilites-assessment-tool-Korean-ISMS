# Windows Server Vulnerability Assessment (W-01 ~ W-64)

The checks implement the Windows Server items in
`guide/주통기/주통기_windows.md`. Every `checkWxx.go` owns both the PowerShell
commands needed for that item and its Go evaluation. PowerShell collects and
formats evidence; it does not decide whether the host is compliant. Windows
services are the only shared inventory and are collected once before W-01 ~
W-64 run. The shared engine otherwise only executes PowerShell and provides
small, pure parsing helpers.

Each result keeps the fields separate:

- `RawConfig`: every output value returned by the item's PowerShell collection.
- `ProcessedConfig`: only the key values extracted from `RawConfig` and used by
  the Go evaluator. It must not contain a human-readable judgement message.
- `VulnerableConfig`: only the concrete values or lines from the extracted
  values that actually caused a vulnerable judgement. It is empty for every
  non-vulnerable result.

- `StatusGood`: the collected setting meets the guide criterion.
- `StatusVulnerable`: the collected setting fails the guide criterion.
- `StatusInterview`: business necessity, an external service configuration, or an
  up-to-date vendor state must be confirmed by an operator.
- `StatusNotApplicable`: the legacy feature does not apply to this OS or role.
- `StatusError`: evidence collection could not be completed.

Every item tracks successful and failed collection commands independently. A
failed command does not stop the remaining commands. `StatusError` is returned
only when none of the item's collection commands succeeded; partial collection
keeps the evaluator's result and records the failed commands in `ErrMsg`.

Run the binary on a Windows host with PowerShell available. Results are written
to `windows-assessment.json`.
