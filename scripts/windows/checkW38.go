package main

type W38Input struct {
	Os       string
	Hotfixes string
}

func checkW38(ctx ScanContext) CheckResult {
	const code = "W-38"
	const description = "주기적 보안 패치 및 벤더 권고사항 적용"
	input, errs := loadW38Input(ctx)
	result := evalW38(input)
	result.Code = code
	result.Description = description
	return resultWithErrors(result, errs)
}

func loadW38Input(ctx ScanContext) (W38Input, []string) {
	var input W38Input
	var errs []string
	if output, err := runPowerShell(`
$ErrorActionPreference='Stop'
Get-CimInstance Win32_OperatingSystem | ForEach-Object { $_.Caption + '|' + $_.Version + '|' + $_.BuildNumber }
`); err != nil {
		errs = append(errs, err.Error())
	} else {
		input.Os = output
	}
	if output, err := runPowerShell(`
$ErrorActionPreference='Stop'
Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 20 | ForEach-Object { $_.HotFixID + '|' + $_.InstalledOn }
`); err != nil {
		errs = append(errs, err.Error())
	} else {
		input.Hotfixes = output
	}
	return input, errs
}

func evalW38(input W38Input) CheckResult {
	rawConfig := buildRawConfig("os", input.Os, "hotfixes", input.Hotfixes)
	return interviewResult("최근 Hotfix 목록을 수집했습니다. 최신 보안 패치와 조직의 적용 절차를 대조해야 합니다.", rawConfig)
}
