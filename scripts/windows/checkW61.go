package main

import "strings"

type W61Input struct {
	Volumes string
}

func checkW61(ctx ScanContext) CheckResult {
	const code = "W-61"
	const description = "파일 및 디렉터리 보호"
	input, errs := loadW61Input(ctx)
	result := evalW61(input)
	result.Code = code
	result.Description = description
	return resultWithErrors(result, errs)
}

func loadW61Input(ctx ScanContext) (W61Input, []string) {
	var input W61Input
	var errs []string
	if output, err := runPowerShell(`
$ErrorActionPreference='Stop'
Get-CimInstance Win32_LogicalDisk -Filter 'DriveType = 3' | ForEach-Object { $_.DeviceID + '|' + $_.FileSystem }
`); err != nil {
		errs = append(errs, err.Error())
	} else {
		input.Volumes = output
	}
	return input, errs
}

func evalW61(input W61Input) CheckResult {
	rawConfig := buildRawConfig("volumes", input.Volumes)
	if evidenceUnavailable(input.Volumes) {
		return interviewResult("고정 디스크 파일 시스템을 수집할 수 없습니다.", rawConfig)
	}
	if allLinesContain(input.Volumes, "|NTFS") {
		return goodResult("모든 고정 디스크가 NTFS 파일 시스템입니다.", rawConfig)
	}
	var vulnerableLines []string
	for _, line := range nonEmptyLines(input.Volumes) {
		if !strings.HasSuffix(strings.ToUpper(strings.TrimSpace(line)), "|NTFS") {
			vulnerableLines = append(vulnerableLines, line)
		}
	}
	return vulnerableResult("NTFS가 아닌 고정 디스크가 있습니다.", strings.Join(vulnerableLines, "\n"), rawConfig)
}
