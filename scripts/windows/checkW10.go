package main

import "strings"

type W10Input struct{ RegistryEvidence string }

func checkW10(ctx ScanContext) CheckResult {
	const code = "W-10"
	const description = "마지막 사용자 이름 표시 안 함"
	input, errs := loadW10Input()
	result := evalW10(input)
	result.Code = code
	result.Description = description
	return resultWithErrors(result, errs)
}

func loadW10Input() (W10Input, []string) {
	const script = `
$ErrorActionPreference = 'Stop'
$path='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; $name='DontDisplayLastUserName'
if (-not (Test-Path -LiteralPath $path -ErrorAction Stop)) { $name+'=__MISSING__' }
else { $item=Get-ItemProperty -LiteralPath $path -ErrorAction Stop; $p=$item.PSObject.Properties[$name]; if($null -eq $p){$name+'=__MISSING__'}elseif($null -eq $p.Value){$name+'=__EMPTY__'}else{$name+'='+[string]$p.Value} }
`
	output, err := runPowerShell(script)
	if err != nil {
		return W10Input{}, []string{err.Error()}
	}
	return W10Input{RegistryEvidence: output}, nil
}

func evalW10(input W10Input) CheckResult {
	value := strings.TrimSpace(strings.TrimPrefix(input.RegistryEvidence, "DontDisplayLastUserName="))
	if value == "__MISSING__" || value == "__EMPTY__" || value == "" {
		return interviewResult("마지막 사용자 이름 표시 정책의 유효 값을 확인할 수 없습니다.", input.RegistryEvidence)
	}
	if value == "1" {
		return goodResult("DontDisplayLastUserName=1, 마지막 사용자 이름 표시 안 함이 사용입니다.", input.RegistryEvidence)
	}
	return vulnerableResult("DontDisplayLastUserName="+value, input.RegistryEvidence, input.RegistryEvidence)
}
