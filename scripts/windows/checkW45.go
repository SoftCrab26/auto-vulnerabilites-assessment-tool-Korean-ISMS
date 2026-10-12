package main

import "strings"

type W45Input struct {
	Antivirus string
}

func checkW45(ctx ScanContext) CheckResult {
	const code = "W-45"
	const description = "백신 프로그램 설치"
	input, errs := loadW45Input(ctx)
	result := evalW45(input)
	result.Code = code
	result.Description = description
	return resultWithErrors(result, errs)
}

func loadW45Input(ctx ScanContext) (W45Input, []string) {
	var input W45Input
	var errs []string
	if output, err := runPowerShell(`
$ErrorActionPreference='Stop'
if (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue) {
    $status = Get-MpComputerStatus
    $ageHours = -1
    if ($null -ne $status.AntivirusSignatureLastUpdated) { $ageHours = [math]::Floor(((Get-Date) - $status.AntivirusSignatureLastUpdated).TotalHours) }
    'Defender|' + $status.AntivirusEnabled + '|' + $status.AntispywareEnabled + '|' + $status.AntivirusSignatureLastUpdated + '|' + $ageHours
  } else {
    Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction SilentlyContinue | ForEach-Object { $_.displayName + '|' + $_.productState }
  }
`); err != nil {
		errs = append(errs, err.Error())
	} else {
		input.Antivirus = output
	}
	return input, errs
}

func evalW45(input W45Input) CheckResult {
	rawConfig := buildRawConfig("antivirus", input.Antivirus)
	if evidenceUnavailable(input.Antivirus) {
		return interviewResult("백신 제품 정보를 수집할 수 없습니다. 백신 콘솔 또는 설치 프로그램을 확인해야 합니다.", rawConfig)
	}
	if strings.TrimSpace(input.Antivirus) != "" && !strings.HasPrefix(input.Antivirus, "ERROR:") {
		return goodResult("백신 제품 상태를 수집했습니다.", rawConfig)
	}
	return vulnerableResult("백신 제품 정보를 찾지 못했습니다.", "antivirus="+input.Antivirus, rawConfig)
}
