package main

import (
	"strconv"
	"strings"
)

type W39Input struct {
	Antivirus string
}

func checkW39(ctx ScanContext) CheckResult {
	const code = "W-39"
	const description = "백신 프로그램 업데이트"
	input, errs := loadW39Input(ctx)
	result := evalW39(input)
	result.Code = code
	result.Description = description
	return resultWithErrors(result, errs)
}

func loadW39Input(ctx ScanContext) (W39Input, []string) {
	var input W39Input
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

func evalW39(input W39Input) CheckResult {
	rawConfig := buildRawConfig("antivirus", input.Antivirus)
	parts := strings.Split(input.Antivirus, "|")
	if len(parts) >= 5 && strings.EqualFold(parts[0], "Defender") && strings.EqualFold(parts[1], "true") && strings.EqualFold(parts[2], "true") {
		ageHours := intValue(parts[4], -1)
		if ageHours >= 0 && ageHours <= 168 {
			return goodResult("Microsoft Defender가 활성화되어 있고 엔진 서명이 "+strconv.Itoa(ageHours)+"시간 전에 업데이트되었습니다.", rawConfig)
		}
	}
	return interviewResult("백신 제품 상태를 수집했습니다. 최신 엔진 여부와 망 분리 환경의 업데이트 절차는 제품 콘솔·운영 증적으로 확인해야 합니다.", rawConfig)
}
