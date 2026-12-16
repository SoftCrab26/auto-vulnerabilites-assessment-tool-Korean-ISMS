package main

type W38Input struct {
	Os       string
	Hotfixes string
}

func checkW38(ctx ScanContext) CheckResult {
	const code = "W-38"
	const description = "주기적 보안 패치 및 벤더 권고사항 적용"
	input, hasData, err := loadW38Input(ctx)
	return newCheckResultBuilder(evalW38(input)).
		withError(err, hasData).
		withCheck(code, description).
		build()
}

func loadW38Input(ctx ScanContext) (W38Input, bool, error) {
	var input W38Input
	var err error
	hasData := false
	if output, commandErr := runPowerShell(`
$ErrorActionPreference='Stop'
Get-CimInstance Win32_OperatingSystem | ForEach-Object { $_.Caption + '|' + $_.Version + '|' + $_.BuildNumber }
`); commandErr != nil {
		err = appendError(err, commandErr)
	} else {
		input.Os = output
		hasData = true
	}
	if output, commandErr := runPowerShell(`
$ErrorActionPreference='Stop'
Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 20 | ForEach-Object { $_.HotFixID + '|' + $_.InstalledOn }
`); commandErr != nil {
		err = appendError(err, commandErr)
	} else {
		input.Hotfixes = output
		hasData = true
	}
	return input, hasData, err
}

func evalW38(input W38Input) CheckResult {
	rawConfig := buildRawConfig("os", input.Os, "hotfixes", input.Hotfixes)
	return interviewResult(rawConfig, rawConfig)
}
