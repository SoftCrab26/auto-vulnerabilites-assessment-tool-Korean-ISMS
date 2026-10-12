package main

import "strings"

type W20Input struct {
	Netbios string
}

func checkW20(ctx ScanContext) CheckResult {
	const code = "W-20"
	const description = "NetBIOS 바인딩 서비스 구동 점검"
	input, errs := loadW20Input(ctx)
	result := evalW20(input)
	result.Code = code
	result.Description = description
	return resultWithErrors(result, errs)
}

func loadW20Input(ctx ScanContext) (W20Input, []string) {
	var input W20Input
	var errs []string
	if output, err := runPowerShell(`
$ErrorActionPreference='Stop'
Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True' | ForEach-Object { $_.Description + '|' + $_.TcpipNetbiosOptions }
`); err != nil {
		errs = append(errs, err.Error())
	} else {
		input.Netbios = output
	}
	return input, errs
}

func evalW20(input W20Input) CheckResult {
	rawConfig := buildRawConfig("netbios", input.Netbios)
	if evidenceUnavailable(input.Netbios) {
		return interviewResult("IP 사용 어댑터의 NetBIOS 설정을 수집할 수 없습니다.", rawConfig)
	}
	if allLinesContain(input.Netbios, "|2") {
		return goodResult("모든 IP 사용 어댑터에서 NetBIOS가 사용 안 함입니다.", rawConfig)
	}
	if strings.Contains(input.Netbios, "|1") {
		var vulnerableLines []string
		for _, line := range nonEmptyLines(input.Netbios) {
			if strings.HasSuffix(strings.TrimSpace(line), "|1") {
				vulnerableLines = append(vulnerableLines, line)
			}
		}
		return vulnerableResult("NetBIOS가 명시적으로 사용 설정된 어댑터가 있습니다.", strings.Join(vulnerableLines, "\n"), rawConfig)
	}
	return interviewResult("NetBIOS가 DHCP 설정을 따르는 어댑터가 있습니다. DHCP의 NetBIOS 설정을 확인해야 합니다.", rawConfig)
}
