package main

type W27Input struct {
	Os       string
	Hotfixes string
}

func checkW27(ctx ScanContext) CheckResult {
	const code = "W-27"
	const description = "최신 Windows OS Build 버전 적용"
	input, errs := loadW27Input(ctx)
	result := evalW27(input)
	result.Code = code
	result.Description = description
	return resultWithErrors(result, errs)
}

func loadW27Input(ctx ScanContext) (W27Input, []string) {
	var input W27Input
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

func evalW27(input W27Input) CheckResult {
	rawConfig := buildRawConfig("os", input.Os, "hotfixes", input.Hotfixes)
	return interviewResult("현재 OS Build와 최근 Hotfix 목록을 수집했습니다. 벤더 최신 Build 및 조직의 패치 절차와 대조해야 합니다.", rawConfig)
}
