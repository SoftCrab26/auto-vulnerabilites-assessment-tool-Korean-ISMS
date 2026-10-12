package main

import "strings"

type W12Input struct{ SecurityPolicy, RegistryEvidence string }

func checkW12(ctx ScanContext) CheckResult {
	const code = "W-12"
	const description = "익명 SID/이름 변환 허용 해제"
	input, errs := loadW12Input()
	result := evalW12(input)
	result.Code, result.Description = code, description
	return resultWithErrors(result, errs)
}

func loadW12Input() (W12Input, []string) {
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
	var errs []string
	if output, err := runPowerShell(policyScript); err != nil {
		errs = append(errs, err.Error())
	} else {
		input.SecurityPolicy = output
	}
	if output, err := runPowerShell(registryScript); err != nil {
		errs = append(errs, err.Error())
	} else {
		input.RegistryEvidence = output
	}
	return input, errs
}

func evalW12(input W12Input) CheckResult {
	raw := "securityPolicy:\n" + input.SecurityPolicy + "\nregistry:\n" + input.RegistryEvidence
	value := strings.TrimSpace(strings.TrimPrefix(input.RegistryEvidence, "LsaAnonymousNameLookup="))
	vulnerableConfig := input.RegistryEvidence
	if registryMissing(value) {
		value = policyValue(input.SecurityPolicy, "LSAAnonymousNameLookup")
		vulnerableConfig = configLine(input.SecurityPolicy, "LSAAnonymousNameLookup")
	}
	if value == "0" {
		return goodResult("LsaAnonymousNameLookup=0, 익명 SID/이름 변환이 사용 안 함입니다.", raw)
	}
	if value == "" || value == "__EMPTY__" {
		return interviewResult("익명 SID/이름 변환 정책의 유효 값을 수집할 수 없습니다.", raw)
	}
	return vulnerableResult("LsaAnonymousNameLookup="+value, vulnerableConfig, raw)
}
