package main

import "strings"

type W20Input struct {
	Netbios string
}

func checkW20(ctx ScanContext) CheckResult {
	const code = "W-20"
	const description = "NetBIOS 바인딩 서비스 구동 점검"
	input, hasData, err := loadW20Input(ctx)
	return newCheckResultBuilder(evalW20(input)).
		withError(err, hasData).
		withCheck(code, description).
		build()
}

func loadW20Input(ctx ScanContext) (W20Input, bool, error) {
	var input W20Input
	var err error
	hasData := false
	if output, commandErr := runPowerShell(`
$ErrorActionPreference='Stop'
Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True' | ForEach-Object { $_.Description + '|' + $_.TcpipNetbiosOptions }
`); commandErr != nil {
		err = appendError(err, commandErr)
	} else {
		input.Netbios = output
		hasData = true
	}
	return input, hasData, err
}

func evalW20(input W20Input) CheckResult {
	rawConfig := buildRawConfig("netbios", input.Netbios)
	processed := input.Netbios
	if evidenceUnavailable(input.Netbios) {
		return interviewResult("netbios=<unavailable>", rawConfig)
	}
	if allLinesContain(input.Netbios, "|2") {
		return goodResult(processed, rawConfig)
	}
	if strings.Contains(input.Netbios, "|1") {
		var vulnerableLines []string
		for _, line := range nonEmptyLines(input.Netbios) {
			if strings.HasSuffix(strings.TrimSpace(line), "|1") {
				vulnerableLines = append(vulnerableLines, line)
			}
		}
		return vulnerableResult(processed, strings.Join(vulnerableLines, "\n"), rawConfig)
	}
	return interviewResult(processed, rawConfig)
}
