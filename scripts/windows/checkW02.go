package main

import "strings"

type W02Input struct {
	Accounts string
}

func checkW02(ctx ScanContext) CheckResult {
	const code = "W-02"
	const description = "Guest 계정 비활성화"
	input, hasData, err := loadW02Input()
	return newCheckResultBuilder(evalW02(input)).
		withError(err, hasData).
		withCheck(code, description).
		build()
}

func loadW02Input() (W02Input, bool, error) {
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
		return W02Input{}, false, err
	}
	return W02Input{Accounts: accounts}, true, nil
}

func evalW02(input W02Input) CheckResult {
	accounts := strings.TrimSpace(input.Accounts)
	if accounts == "" || strings.HasPrefix(accounts, "ERROR:") {
		return interviewResult("GuestAccount=<unavailable>", input.Accounts)
	}
	for _, line := range nonEmptyLines(input.Accounts) {
		parts := strings.Split(line, "|")
		if len(parts) >= 3 && strings.HasSuffix(parts[2], "-501") {
			if strings.EqualFold(parts[1], "false") {
				return goodResult(line, input.Accounts)
			}
			return vulnerableResult(line, line, input.Accounts)
		}
	}
	return goodResult("GuestAccount=<not-found>", input.Accounts)
}
