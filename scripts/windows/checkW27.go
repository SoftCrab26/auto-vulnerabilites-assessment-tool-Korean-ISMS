package main

type W27Input struct {
	Os       string
	Hotfixes string
}

func checkW27(ctx ScanContext) CheckResult {
	const code = "W-27"
	const description = "최신 Windows OS Build 버전 적용"
	input, hasData, err := loadW27Input(ctx)
	return newCheckResultBuilder(evalW27(input)).
		withError(err, hasData).
		withCheck(code, description).
		build()
}

func loadW27Input(ctx ScanContext) (W27Input, bool, error) {
	var input W27Input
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

func evalW27(input W27Input) CheckResult {
	rawConfig := buildRawConfig("os", input.Os, "hotfixes", input.Hotfixes)
	return interviewResult(rawConfig, rawConfig)
}
