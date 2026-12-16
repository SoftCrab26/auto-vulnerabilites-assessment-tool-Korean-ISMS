package main

import "strings"

type W10Input struct{ RegistryEvidence string }

func checkW10(ctx ScanContext) CheckResult {
	const code = "W-10"
	const description = "마지막 사용자 이름 표시 안 함"
	input, hasData, err := loadW10Input()
	return newCheckResultBuilder(evalW10(input)).
		withError(err, hasData).
		withCheck(code, description).
		build()
}

func loadW10Input() (W10Input, bool, error) {
	const script = `
$ErrorActionPreference = 'Stop'
$path='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; $name='DontDisplayLastUserName'
if (-not (Test-Path -LiteralPath $path -ErrorAction Stop)) { $name+'=__MISSING__' }
else { $item=Get-ItemProperty -LiteralPath $path -ErrorAction Stop; $p=$item.PSObject.Properties[$name]; if($null -eq $p){$name+'=__MISSING__'}elseif($null -eq $p.Value){$name+'=__EMPTY__'}else{$name+'='+[string]$p.Value} }
`
	output, err := runPowerShell(script)
	if err != nil {
		return W10Input{}, false, err
	}
	return W10Input{RegistryEvidence: output}, true, nil
}

func evalW10(input W10Input) CheckResult {
	value := strings.TrimSpace(strings.TrimPrefix(input.RegistryEvidence, "DontDisplayLastUserName="))
	processed := "DontDisplayLastUserName=" + value
	if value == "__MISSING__" || value == "__EMPTY__" || value == "" {
		return interviewResult(processed, input.RegistryEvidence)
	}
	if value == "1" {
		return goodResult(processed, input.RegistryEvidence)
	}
	return vulnerableResult(processed, input.RegistryEvidence, input.RegistryEvidence)
}
