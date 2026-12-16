package main

import (
	"strings"
)

type W39Input struct {
	Antivirus string
}

func checkW39(ctx ScanContext) CheckResult {
	const code = "W-39"
	const description = "백신 프로그램 업데이트"
	input, hasData, err := loadW39Input(ctx)
	return newCheckResultBuilder(evalW39(input)).
		withError(err, hasData).
		withCheck(code, description).
		build()
}

func loadW39Input(ctx ScanContext) (W39Input, bool, error) {
	var input W39Input
	var err error
	hasData := false
	if output, commandErr := runPowerShell(`
$ErrorActionPreference='Stop'
if (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue) {
    $status = Get-MpComputerStatus
    $ageHours = -1
    if ($null -ne $status.AntivirusSignatureLastUpdated) { $ageHours = [math]::Floor(((Get-Date) - $status.AntivirusSignatureLastUpdated).TotalHours) }
    'Defender|' + $status.AntivirusEnabled + '|' + $status.AntispywareEnabled + '|' + $status.AntivirusSignatureLastUpdated + '|' + $ageHours
  } else {
    Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction SilentlyContinue | ForEach-Object { $_.displayName + '|' + $_.productState }
  }
`); commandErr != nil {
		err = appendError(err, commandErr)
	} else {
		input.Antivirus = output
		hasData = true
	}
	return input, hasData, err
}

func evalW39(input W39Input) CheckResult {
	rawConfig := buildRawConfig("antivirus", input.Antivirus)
	processed := "antivirus=" + input.Antivirus
	parts := strings.Split(input.Antivirus, "|")
	if len(parts) >= 5 && strings.EqualFold(parts[0], "Defender") && strings.EqualFold(parts[1], "true") && strings.EqualFold(parts[2], "true") {
		ageHours := intValue(parts[4], -1)
		if ageHours >= 0 && ageHours <= 168 {
			return goodResult(processed, rawConfig)
		}
	}
	return interviewResult(processed, rawConfig)
}
