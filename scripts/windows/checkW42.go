package main

import "strings"

type W42Input struct {
	Os        string
	EventLogs string
}

func checkW42(ctx ScanContext) CheckResult {
	const code = "W-42"
	const description = "이벤트 로그 관리 설정"
	input, hasData, err := loadW42Input(ctx)
	return newCheckResultBuilder(evalW42(input)).
		withError(err, hasData).
		withCheck(code, description).
		build()
}

func loadW42Input(ctx ScanContext) (W42Input, bool, error) {
	var input W42Input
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
foreach ($log in @('System', 'Security', 'Application')) { $size = (wevtutil.exe gl $log | Select-String 'maxSize:').ToString().Trim(); $retention = (wevtutil.exe gl $log | Select-String 'retention:').ToString().Trim(); $log + '|' + $size + '|' + $retention }
`); commandErr != nil {
		err = appendError(err, commandErr)
	} else {
		input.EventLogs = output
		hasData = true
	}
	return input, hasData, err
}

func evalW42(input W42Input) CheckResult {
	rawConfig := buildRawConfig("os", input.Os, "eventLogs", input.EventLogs)
	processed := buildRawConfig("os", input.Os, "eventLogs", input.EventLogs)
	logs := nonEmptyLines(input.EventLogs)
	if len(logs) == 0 {
		return interviewResult(processed, rawConfig)
	}
	for _, line := range logs {
		markerIndex := strings.Index(line, "maxSize:")
		if markerIndex < 0 {
			return interviewResult(processed, rawConfig)
		}
		sizeText := line[markerIndex+len("maxSize:"):]
		for len(sizeText) > 0 && (sizeText[0] < '0' || sizeText[0] > '9') {
			sizeText = sizeText[1:]
		}
		end := 0
		for end < len(sizeText) && sizeText[end] >= '0' && sizeText[end] <= '9' {
			end++
		}
		size := intValue(sizeText[:end], -1)
		if size < 0 {
			return interviewResult(processed, rawConfig)
		}
		if size < 10485760 {
			return vulnerableResult(processed, line, rawConfig)
		}
	}
	if versionAtLeast(input.Os, 6) {
		return goodResult(processed, rawConfig)
	}
	return interviewResult(processed, rawConfig)
}
