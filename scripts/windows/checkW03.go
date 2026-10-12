package main

import "strings"

type W03Input struct {
	Accounts string
}

func checkW03(ctx ScanContext) CheckResult {
	const code = "W-03"
	const description = "불필요한 계정 제거"
	input, errs := loadW03Input()
	result := evalW03(input)
	result.Code = code
	result.Description = description
	return resultWithErrors(result, errs)
}

func loadW03Input() (W03Input, []string) {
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
		return W03Input{}, []string{err.Error()}
	}
	return W03Input{Accounts: accounts}, nil
}

func evalW03(input W03Input) CheckResult {
	accounts := strings.TrimSpace(input.Accounts)
	if accounts == "" || strings.HasPrefix(accounts, "ERROR:") {
		return interviewResult("로컬 계정 목록을 수집할 수 없습니다. 수집 권한과 실행 환경을 확인해야 합니다.", input.Accounts)
	}

	return interviewResult("로컬 계정 목록을 수집했습니다. 업무 계정 목록과 대조하여 불필요 계정을 확인해야 합니다.", input.Accounts)
}
