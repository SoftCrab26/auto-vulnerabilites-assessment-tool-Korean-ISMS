package main

import "strings"

type W61Input struct {
	Volumes string
}

func checkW61(ctx ScanContext) CheckResult {
	const code = "W-61"
	const description = "파일 및 디렉터리 보호"
	input, hasData, err := loadW61Input(ctx)
	return newCheckResultBuilder(evalW61(input)).
		withError(err, hasData).
		withCheck(code, description).
		build()
}

func loadW61Input(ctx ScanContext) (W61Input, bool, error) {
	var input W61Input
	var err error
	hasData := false
	if output, commandErr := runPowerShell(`
$ErrorActionPreference='Stop'
Get-CimInstance Win32_LogicalDisk -Filter 'DriveType = 3' | ForEach-Object { $_.DeviceID + '|' + $_.FileSystem }
`); commandErr != nil {
		err = appendError(err, commandErr)
	} else {
		input.Volumes = output
		hasData = true
	}
	return input, hasData, err
}

func evalW61(input W61Input) CheckResult {
	rawConfig := buildRawConfig("volumes", input.Volumes)
	processed := "volumes=" + input.Volumes
	if evidenceUnavailable(input.Volumes) {
		return interviewResult(processed, rawConfig)
	}
	if allLinesContain(input.Volumes, "|NTFS") {
		return goodResult(processed, rawConfig)
	}
	var vulnerableLines []string
	for _, line := range nonEmptyLines(input.Volumes) {
		if !strings.HasSuffix(strings.ToUpper(strings.TrimSpace(line)), "|NTFS") {
			vulnerableLines = append(vulnerableLines, line)
		}
	}
	return vulnerableResult(processed, strings.Join(vulnerableLines, "\n"), rawConfig)
}
