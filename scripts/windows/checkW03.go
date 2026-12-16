package main

import "strings"

type W03Input struct {
	Accounts string
}

func checkW03(ctx ScanContext) CheckResult {
	const code = "W-03"
	const description = "불필요한 계정 제거"
	input, hasData, err := loadW03Input()
	return newCheckResultBuilder(evalW03(input)).
		withError(err, hasData).
		withCheck(code, description).
		build()
}

func loadW03Input() (W03Input, bool, error) {
	const script = `
$ErrorActionPreference = 'Stop'
if (Get-Command Get-LocalUser -ErrorAction SilentlyContinue) {
  Get-LocalUser | ForEach-Object { $_.Name + '|' + $_.Enabled + '|' + $_.SID.Value }
} else {
  Get-CimInstance Win32_UserAccount -Filter "LocalAccount=True" |
    ForEach-Object { $_.Name + '|' + (-not $_.Disabled) + '|' + $_.SID }
}
`

	accounts, err := runPowerShell(script)
	if err != nil {
		return W03Input{}, false, err
	}
	return W03Input{Accounts: accounts}, true, nil
}

func evalW03(input W03Input) CheckResult {
	accounts := strings.TrimSpace(input.Accounts)
	if accounts == "" || strings.HasPrefix(accounts, "ERROR:") {
		return interviewResult("LocalAccounts=<unavailable>", input.Accounts)
	}

	return interviewResult(accounts, input.Accounts)
}
