package main

import "strings"

type W62Input struct {
	StartupCommands string
}

func checkW62(ctx ScanContext) CheckResult {
	const code = "W-62"
	const description = "시작프로그램 목록 분석"
	input, hasData, err := loadW62Input(ctx)
	return newCheckResultBuilder(evalW62(input)).
		withError(err, hasData).
		withCheck(code, description).
		build()
}

func loadW62Input(ctx ScanContext) (W62Input, bool, error) {
	var input W62Input
	var err error
	hasData := false
	if output, commandErr := runPowerShell(`
$ErrorActionPreference='Stop'
Get-CimInstance Win32_StartupCommand | ForEach-Object { $_.Name + '|' + $_.Command + '|' + $_.Location }
`); commandErr != nil {
		err = appendError(err, commandErr)
	} else {
		input.StartupCommands = output
		hasData = true
	}
	return input, hasData, err
}

func evalW62(input W62Input) CheckResult {
	rawConfig := buildRawConfig("startupCommands", input.StartupCommands)
	processed := "startupCommands=" + input.StartupCommands
	if len(nonEmptyLines(input.StartupCommands)) == 0 {
		return goodResult(processed, rawConfig)
	}
	allKnownCommands := true
	for _, command := range nonEmptyLines(input.StartupCommands) {
		normalized := strings.ToLower(strings.ReplaceAll(command, "/", "\\"))
		if !strings.Contains(normalized, "\\windows\\system32\\onedrivesetup.exe") && !strings.Contains(normalized, "\\microsoft\\onedrive\\onedrive.exe") {
			allKnownCommands = false
			break
		}
	}
	if allKnownCommands {
		return goodResult(processed, rawConfig)
	}
	return interviewResult(processed, rawConfig)
}
