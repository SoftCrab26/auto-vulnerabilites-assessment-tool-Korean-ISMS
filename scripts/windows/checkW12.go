package main

import "strings"

type W12Input struct{ SecurityPolicy, RegistryEvidence string }

func checkW12(ctx ScanContext) CheckResult {
	const code = "W-12"
	const description = "익명 SID/이름 변환 허용 해제"
	input, hasData, err := loadW12Input()
	return newCheckResultBuilder(evalW12(input)).
		withError(err, hasData).
		withCheck(code, description).
		build()
}

func loadW12Input() (W12Input, bool, error) {
	const policyScript = `
$ErrorActionPreference='Stop'; $path=Join-Path $env:TEMP ('secuwow-w12-'+[guid]::NewGuid().ToString()+'.inf')
try { secedit.exe /export /cfg $path /areas SECURITYPOLICY /quiet | Out-Null; Get-Content -LiteralPath $path -Raw -ErrorAction Stop }
finally { if(Test-Path -LiteralPath $path){Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue} }
`
	const registryScript = `
$ErrorActionPreference='Stop'; $path='HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; $name='LsaAnonymousNameLookup'
if(-not(Test-Path -LiteralPath $path -ErrorAction Stop)){$name+'=__MISSING__'}else{$item=Get-ItemProperty -LiteralPath $path -ErrorAction Stop;$p=$item.PSObject.Properties[$name];if($null -eq $p){$name+'=__MISSING__'}elseif($null -eq $p.Value){$name+'=__EMPTY__'}else{$name+'='+[string]$p.Value}}
`
	var input W12Input
	var err error
	hasData := false
	if output, commandErr := runPowerShell(policyScript); commandErr != nil {
		err = appendError(err, commandErr)
	} else {
		input.SecurityPolicy = output
		hasData = true
	}
	if output, commandErr := runPowerShell(registryScript); commandErr != nil {
		err = appendError(err, commandErr)
	} else {
		input.RegistryEvidence = output
		hasData = true
	}
	return input, hasData, err
}

func evalW12(input W12Input) CheckResult {
	raw := "securityPolicy:\n" + input.SecurityPolicy + "\nregistry:\n" + input.RegistryEvidence
	value := strings.TrimSpace(strings.TrimPrefix(input.RegistryEvidence, "LsaAnonymousNameLookup="))
	if registryMissing(value) {
		value = policyValue(input.SecurityPolicy, "LSAAnonymousNameLookup")
	}
	processed := "LsaAnonymousNameLookup=" + value
	if value == "0" {
		return goodResult(processed, raw)
	}
	if value == "" || value == "__EMPTY__" {
		return interviewResult(processed, raw)
	}
	return vulnerableResult(processed, processed, raw)
}
