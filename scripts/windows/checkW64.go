package main

import "strings"

type W64Input struct {
	Firewall string
}

func checkW64(ctx ScanContext) CheckResult {
	const code = "W-64"
	const description = "윈도우 방화벽 설정"
	input, hasData, err := loadW64Input(ctx)
	return newCheckResultBuilder(evalW64(input)).
		withError(err, hasData).
		withCheck(code, description).
		build()
}

func loadW64Input(ctx ScanContext) (W64Input, bool, error) {
	var input W64Input
	var err error
	hasData := false
	if output, commandErr := runPowerShell(`
$ErrorActionPreference='Stop'
if (Get-Command Get-NetFirewallProfile -ErrorAction SilentlyContinue) { Get-NetFirewallProfile | ForEach-Object { $_.Name + '|' + $_.Enabled } } else { netsh.exe advfirewall show allprofiles state }
`); commandErr != nil {
		err = appendError(err, commandErr)
	} else {
		input.Firewall = output
		hasData = true
	}
	return input, hasData, err
}

func evalW64(input W64Input) CheckResult {
	rawConfig := buildRawConfig("firewall", input.Firewall)
	processed := "firewall=" + input.Firewall
	firewall := strings.ToLower(input.Firewall)
	if firewall == "" {
		return interviewResult(processed, rawConfig)
	}
	if strings.Contains(firewall, "|false") || strings.Contains(firewall, " state off") {
		var vulnerableLines []string
		for _, line := range nonEmptyLines(input.Firewall) {
			lower := strings.ToLower(line)
			if strings.Contains(lower, "|false") || strings.Contains(lower, " state off") {
				vulnerableLines = append(vulnerableLines, line)
			}
		}
		return vulnerableResult(processed, strings.Join(vulnerableLines, "\n"), rawConfig)
	}
	return goodResult(processed, rawConfig)
}
