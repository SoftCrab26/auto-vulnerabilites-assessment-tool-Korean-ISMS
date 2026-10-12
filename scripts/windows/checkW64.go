package main

import "strings"

type W64Input struct {
	Firewall string
}

func checkW64(ctx ScanContext) CheckResult {
	const code = "W-64"
	const description = "윈도우 방화벽 설정"
	input, errs := loadW64Input(ctx)
	result := evalW64(input)
	result.Code = code
	result.Description = description
	return resultWithErrors(result, errs)
}

func loadW64Input(ctx ScanContext) (W64Input, []string) {
	var input W64Input
	var errs []string
	if output, err := runPowerShell(`
$ErrorActionPreference='Stop'
if (Get-Command Get-NetFirewallProfile -ErrorAction SilentlyContinue) { Get-NetFirewallProfile | ForEach-Object { $_.Name + '|' + $_.Enabled } } else { netsh.exe advfirewall show allprofiles state }
`); err != nil {
		errs = append(errs, err.Error())
	} else {
		input.Firewall = output
	}
	return input, errs
}

func evalW64(input W64Input) CheckResult {
	rawConfig := buildRawConfig("firewall", input.Firewall)
	firewall := strings.ToLower(input.Firewall)
	if firewall == "" {
		return interviewResult("Windows 방화벽 상태를 수집할 수 없습니다.", rawConfig)
	}
	if strings.Contains(firewall, "|false") || strings.Contains(firewall, " state off") {
		var vulnerableLines []string
		for _, line := range nonEmptyLines(input.Firewall) {
			lower := strings.ToLower(line)
			if strings.Contains(lower, "|false") || strings.Contains(lower, " state off") {
				vulnerableLines = append(vulnerableLines, line)
			}
		}
		return vulnerableResult("하나 이상의 Windows 방화벽 프로필이 사용 안 함입니다.", strings.Join(vulnerableLines, "\n"), rawConfig)
	}
	return goodResult("수집된 Windows 방화벽 프로필이 사용 상태입니다.", rawConfig)
}
