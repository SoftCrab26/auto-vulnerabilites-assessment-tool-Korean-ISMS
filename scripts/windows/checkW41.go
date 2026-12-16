package main

import "strings"

type W41Input struct {
	TimeStatus string
}

func checkW41(ctx ScanContext) CheckResult {
	const code = "W-41"
	const description = "NTP 및 시각 동기화 설정"
	input, hasData, err := loadW41Input(ctx)
	return newCheckResultBuilder(evalW41(input)).
		withError(err, hasData).
		withCheck(code, description).
		build()
}

func loadW41Input(ctx ScanContext) (W41Input, bool, error) {
	var input W41Input
	var err error
	hasData := false
	if output, commandErr := runPowerShell(`
$ErrorActionPreference='Stop'
w32tm.exe /query /status
`); commandErr != nil {
		err = appendError(err, commandErr)
	} else {
		input.TimeStatus = output
		hasData = true
	}
	return input, hasData, err
}

func evalW41(input W41Input) CheckResult {
	rawConfig := buildRawConfig("timeStatus", input.TimeStatus)
	processed := "timeStatus=" + input.TimeStatus
	timeStatus := strings.ToLower(input.TimeStatus)
	if strings.Contains(timeStatus, "local cmos") || strings.Contains(timeStatus, "free-running") {
		return vulnerableResult(processed, input.TimeStatus, rawConfig)
	}
	if strings.Contains(timeStatus, "source") || strings.Contains(timeStatus, "원본") {
		return goodResult(processed, rawConfig)
	}
	return interviewResult(processed, rawConfig)
}
