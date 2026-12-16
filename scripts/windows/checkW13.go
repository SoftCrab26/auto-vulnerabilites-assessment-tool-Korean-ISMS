package main

import "strings"

type W13Input struct{ RegistryEvidence string }

func checkW13(ctx ScanContext) CheckResult {
	const code = "W-13"
	const description = "콘솔 로그온 시 로컬 계정에서 빈 암호 사용 제한"
	input, hasData, err := loadW13Input()
	return newCheckResultBuilder(evalW13(input)).
		withError(err, hasData).
		withCheck(code, description).
		build()
}

func loadW13Input() (W13Input, bool, error) {
	const script = `
$ErrorActionPreference = 'Stop'
$path='HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; $name='LimitBlankPasswordUse'
if (-not (Test-Path -LiteralPath $path -ErrorAction Stop)) { $name+'=__MISSING__' }
else { $item=Get-ItemProperty -LiteralPath $path -ErrorAction Stop; $p=$item.PSObject.Properties[$name]; if($null -eq $p){$name+'=__MISSING__'}elseif($null -eq $p.Value){$name+'=__EMPTY__'}else{$name+'='+[string]$p.Value} }
`
	output, err := runPowerShell(script)
	if err != nil {
		return W13Input{}, false, err
	}
	return W13Input{RegistryEvidence: output}, true, nil
}

func evalW13(input W13Input) CheckResult {
	value := strings.TrimSpace(strings.TrimPrefix(input.RegistryEvidence, "LimitBlankPasswordUse="))
	processed := "LimitBlankPasswordUse=" + value
	if value == "" {
		return interviewResult(processed, input.RegistryEvidence)
	}
	if value == "__MISSING__" || value == "__EMPTY__" {
		return interviewResult(processed, input.RegistryEvidence)
	}
	if value == "1" {
		return goodResult(processed, input.RegistryEvidence)
	}
	return vulnerableResult(processed, input.RegistryEvidence, input.RegistryEvidence)
}
