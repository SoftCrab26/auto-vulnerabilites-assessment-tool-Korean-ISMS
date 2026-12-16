package main

import "strings"

type W45Input struct {
	Antivirus string
}

func checkW45(ctx ScanContext) CheckResult {
	const code = "W-45"
	const description = "백신 프로그램 설치"
	input, hasData, err := loadW45Input(ctx)
	return newCheckResultBuilder(evalW45(input)).
		withError(err, hasData).
		withCheck(code, description).
		build()
}

func loadW45Input(ctx ScanContext) (W45Input, bool, error) {
	var input W45Input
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

func evalW45(input W45Input) CheckResult {
	rawConfig := buildRawConfig("antivirus", input.Antivirus)
	processed := "antivirus=" + input.Antivirus
	if evidenceUnavailable(input.Antivirus) {
		return interviewResult(processed, rawConfig)
	}
	if strings.TrimSpace(input.Antivirus) != "" && !strings.HasPrefix(input.Antivirus, "ERROR:") {
		return goodResult(processed, rawConfig)
	}
	return vulnerableResult(processed, processed, rawConfig)
}
