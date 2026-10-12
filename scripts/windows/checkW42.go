package main

import "strings"

type W42Input struct {
	Os        string
	EventLogs string
}

func checkW42(ctx ScanContext) CheckResult {
	const code = "W-42"
	const description = "이벤트 로그 관리 설정"
	input, errs := loadW42Input(ctx)
	result := evalW42(input)
	result.Code = code
	result.Description = description
	return resultWithErrors(result, errs)
}

func loadW42Input(ctx ScanContext) (W42Input, []string) {
	var input W42Input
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
foreach ($log in @('System', 'Security', 'Application')) { $size = (wevtutil.exe gl $log | Select-String 'maxSize:').ToString().Trim(); $retention = (wevtutil.exe gl $log | Select-String 'retention:').ToString().Trim(); $log + '|' + $size + '|' + $retention }
`); err != nil {
		errs = append(errs, err.Error())
	} else {
		input.EventLogs = output
	}
	return input, errs
}

func evalW42(input W42Input) CheckResult {
	rawConfig := buildRawConfig("os", input.Os, "eventLogs", input.EventLogs)
	logs := nonEmptyLines(input.EventLogs)
	if len(logs) == 0 {
		return interviewResult("이벤트 로그 설정을 수집할 수 없습니다.", rawConfig)
	}
	for _, line := range logs {
		markerIndex := strings.Index(line, "maxSize:")
		if markerIndex < 0 {
			return interviewResult("이벤트 로그 최대 크기 형식을 해석할 수 없습니다.", rawConfig)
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
			return interviewResult("이벤트 로그 최대 크기 형식을 해석할 수 없습니다.", rawConfig)
		}
		if size < 10485760 {
			return vulnerableResult("이벤트 로그 최대 크기="+line, line, rawConfig)
		}
	}
	if versionAtLeast(input.Os, 6) {
		return goodResult("이벤트 로그 최대 크기가 모두 10,240KB 이상입니다. Windows 2008 이상은 90일 덮어쓰기 일수 지정이 지원되지 않습니다.", rawConfig)
	}
	return interviewResult("이벤트 로그 최대 크기는 기준을 충족합니다. 90일 보존 정책을 추가 확인해야 합니다.", rawConfig)
}
