package main

import "strings"

type W41Input struct {
	TimeStatus string
}

func checkW41(ctx ScanContext) CheckResult {
	const code = "W-41"
	const description = "NTP 및 시각 동기화 설정"
	input, errs := loadW41Input(ctx)
	result := evalW41(input)
	result.Code = code
	result.Description = description
	return resultWithErrors(result, errs)
}

func loadW41Input(ctx ScanContext) (W41Input, []string) {
	var input W41Input
	var errs []string
	if output, err := runPowerShell(`
$ErrorActionPreference='Stop'
w32tm.exe /query /status
`); err != nil {
		errs = append(errs, err.Error())
	} else {
		input.TimeStatus = output
	}
	return input, errs
}

func evalW41(input W41Input) CheckResult {
	rawConfig := buildRawConfig("timeStatus", input.TimeStatus)
	timeStatus := strings.ToLower(input.TimeStatus)
	if strings.Contains(timeStatus, "local cmos") || strings.Contains(timeStatus, "free-running") {
		return vulnerableResult("시간 원본이 로컬 하드웨어 시계입니다.", input.TimeStatus, rawConfig)
	}
	if strings.Contains(timeStatus, "source") || strings.Contains(timeStatus, "원본") {
		return goodResult("외부 또는 도메인 시간 원본과 동기화 상태입니다.", rawConfig)
	}
	return interviewResult("시각 동기화 상태를 해석할 수 없습니다.", rawConfig)
}
