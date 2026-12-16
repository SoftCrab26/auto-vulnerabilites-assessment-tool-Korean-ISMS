package main

import "strings"

type W17Input struct {
	RegAutoShareServer string
	RegAutoShareWks    string
	Shares             string
}

func checkW17(ctx ScanContext) CheckResult {
	const code = "W-17"
	const description = "하드디스크 기본 공유 제거"
	input, hasData, err := loadW17Input(ctx)
	return newCheckResultBuilder(evalW17(input)).
		withError(err, hasData).
		withCheck(code, description).
		build()
}

func loadW17Input(ctx ScanContext) (W17Input, bool, error) {
	var input W17Input
	var err error
	hasData := false
	if output, commandErr := runPowerShell(`
$ErrorActionPreference='Stop'; $path='HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'; $name='AutoShareServer'
if(-not(Test-Path -LiteralPath $path -ErrorAction Stop)){'__MISSING__'}else{$item=Get-ItemProperty -LiteralPath $path -ErrorAction Stop;$p=$item.PSObject.Properties[$name];if($null -eq $p){'__MISSING__'}elseif($null -eq $p.Value){'__EMPTY__'}else{[string]$p.Value}}
`); commandErr != nil {
		err = appendError(err, commandErr)
	} else {
		input.RegAutoShareServer = output
		hasData = true
	}
	if output, commandErr := runPowerShell(`
$ErrorActionPreference='Stop'; $path='HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'; $name='AutoShareWks'
if(-not(Test-Path -LiteralPath $path -ErrorAction Stop)){'__MISSING__'}else{$item=Get-ItemProperty -LiteralPath $path -ErrorAction Stop;$p=$item.PSObject.Properties[$name];if($null -eq $p){'__MISSING__'}elseif($null -eq $p.Value){'__EMPTY__'}else{[string]$p.Value}}
`); commandErr != nil {
		err = appendError(err, commandErr)
	} else {
		input.RegAutoShareWks = output
		hasData = true
	}
	if output, commandErr := runPowerShell(`
$ErrorActionPreference='Stop'
Get-CimInstance Win32_Share | ForEach-Object { $_.Name + '|' + $_.Path + '|' + $_.Type }
`); commandErr != nil {
		err = appendError(err, commandErr)
	} else {
		input.Shares = output
		hasData = true
	}
	return input, hasData, err
}

func evalW17(input W17Input) CheckResult {
	rawConfig := buildRawConfig("reg.autoShareServer", input.RegAutoShareServer, "reg.autoShareWks", input.RegAutoShareWks, "shares", input.Shares)
	var defaultShares []string
	for _, line := range nonEmptyLines(input.Shares) {
		lower := strings.ToLower(line)
		if strings.HasPrefix(lower, "c$|") || strings.HasPrefix(lower, "admin$|") {
			defaultShares = append(defaultShares, line)
		}
	}
	processed := buildRawConfig("AutoShareServer", input.RegAutoShareServer, "AutoShareWks", input.RegAutoShareWks, "defaultShares", strings.Join(defaultShares, "\n"))
	if evidenceUnavailable(input.Shares) {
		return interviewResult(processed, rawConfig)
	}
	shares := strings.ToLower(input.Shares)
	if registryMissing(input.RegAutoShareServer) && registryMissing(input.RegAutoShareWks) {
		if strings.Contains(shares, "c$|") || strings.Contains(shares, "admin$|") {
			vulnerableConfig := buildRawConfig("AutoShareServer", input.RegAutoShareServer, "AutoShareWks", input.RegAutoShareWks, "defaultShares", strings.Join(defaultShares, "\n"))
			return vulnerableResult(processed, vulnerableConfig, rawConfig)
		}
		return goodResult(processed, rawConfig)
	}
	if input.RegAutoShareServer == "0" || input.RegAutoShareWks == "0" {
		if !strings.Contains(shares, "c$|") && !strings.Contains(shares, "admin$|") {
			return goodResult(processed, rawConfig)
		}
	}
	vulnerableConfig := buildRawConfig("AutoShareServer", input.RegAutoShareServer, "AutoShareWks", input.RegAutoShareWks)
	return vulnerableResult(processed, vulnerableConfig, rawConfig)
}
