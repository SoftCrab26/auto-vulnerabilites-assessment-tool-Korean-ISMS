package main

import "strings"

type W01Input struct {
	Accounts string
}

func checkW01(ctx ScanContext) CheckResult {
	const code = "W-01"
	const description = "Administrator 계정 이름 변경 등 보안성 강화"
	input, errs := loadW01Input()
	result := evalW01(input)
	result.Code = code
	result.Description = description
	return resultWithErrors(result, errs)
}

func loadW01Input() (W01Input, []string) {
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
		return W01Input{}, []string{err.Error()}
	}
	return W01Input{Accounts: accounts}, nil
}

func evalW01(input W01Input) CheckResult {
	accounts := strings.TrimSpace(input.Accounts)
	if accounts == "" || strings.HasPrefix(accounts, "ERROR:") {
		return interviewResult("로컬 계정 목록을 수집할 수 없습니다. 수집 권한과 실행 환경을 확인해야 합니다.", input.Accounts)
	}

	for _, line := range nonEmptyLines(input.Accounts) {
		parts := strings.Split(line, "|")
		if len(parts) >= 3 && strings.HasSuffix(parts[2], "-500") {
			if !strings.EqualFold(parts[0], "Administrator") {
				return goodResult("기본 Administrator 계정 이름이 변경되어 있습니다.", input.Accounts)
			}
			return interviewResult("기본 Administrator 계정명입니다. 이름 변경 또는 강화된 비밀번호 적용 여부를 확인해야 합니다.", input.Accounts)
		}
	}
	return interviewResult("기본 Administrator 계정의 SID(-500)를 확인할 수 없습니다. 로컬 계정 목록을 확인해야 합니다.", input.Accounts)
}
