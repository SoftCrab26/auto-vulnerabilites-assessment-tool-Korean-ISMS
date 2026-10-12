package main

import "strings"

type W02Input struct {
	Accounts string
}

func checkW02(ctx ScanContext) CheckResult {
	const code = "W-02"
	const description = "Guest 계정 비활성화"
	input, errs := loadW02Input()
	result := evalW02(input)
	result.Code = code
	result.Description = description
	return resultWithErrors(result, errs)
}

func loadW02Input() (W02Input, []string) {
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
		return W02Input{}, []string{err.Error()}
	}
	return W02Input{Accounts: accounts}, nil
}

func evalW02(input W02Input) CheckResult {
	accounts := strings.TrimSpace(input.Accounts)
	if accounts == "" || strings.HasPrefix(accounts, "ERROR:") {
		return interviewResult("로컬 계정 목록을 수집할 수 없습니다. 수집 권한과 실행 환경을 확인해야 합니다.", input.Accounts)
	}
	for _, line := range nonEmptyLines(input.Accounts) {
		parts := strings.Split(line, "|")
		if len(parts) >= 3 && strings.HasSuffix(parts[2], "-501") {
			if strings.EqualFold(parts[1], "false") {
				return goodResult("기본 Guest 계정이 비활성화되어 있습니다.", input.Accounts)
			}
			return vulnerableResult("기본 Guest 계정이 활성화되어 있습니다.", line, input.Accounts)
		}
	}
	return goodResult("기본 Guest 계정이 존재하지 않거나 비활성화 상태입니다.", input.Accounts)
}
