package main

import "strings"

type W01Input struct {
	Accounts string
}

func checkW01(ctx ScanContext) CheckResult {
	const code = "W-01"
	const description = "Administrator 계정 이름 변경 등 보안성 강화"
	input, hasData, err := loadW01Input()
	return newCheckResultBuilder(evalW01(input)).
		withError(err, hasData).
		withCheck(code, description).
		build()
}

func loadW01Input() (W01Input, bool, error) {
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
		return W01Input{}, false, err
	}
	return W01Input{Accounts: accounts}, true, nil
}

func evalW01(input W01Input) CheckResult {
	accounts := strings.TrimSpace(input.Accounts)
	if accounts == "" || strings.HasPrefix(accounts, "ERROR:") {
		return interviewResult("AdministratorAccount=<unavailable>", input.Accounts)
	}

	for _, line := range nonEmptyLines(input.Accounts) {
		parts := strings.Split(line, "|")
		if len(parts) >= 3 && strings.HasSuffix(parts[2], "-500") {
			if !strings.EqualFold(parts[0], "Administrator") {
				return goodResult(line, input.Accounts)
			}
			return interviewResult(line, input.Accounts)
		}
	}
	return interviewResult("AdministratorAccount=<not-found>", input.Accounts)
}
