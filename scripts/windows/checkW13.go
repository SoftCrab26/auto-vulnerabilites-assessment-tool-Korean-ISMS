package main

import "strings"

type W13Input struct{ RegistryEvidence string }

func checkW13(ctx ScanContext) CheckResult {
	const code = "W-13"
	const description = "콘솔 로그온 시 로컬 계정에서 빈 암호 사용 제한"
	input, errs := loadW13Input()
	result := evalW13(input)
	result.Code = code
	result.Description = description
	return resultWithErrors(result, errs)
}

func loadW13Input() (W13Input, []string) {
	const script = `
$ErrorActionPreference = 'Stop'
$path='HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; $name='LimitBlankPasswordUse'
if (-not (Test-Path -LiteralPath $path -ErrorAction Stop)) { $name+'=__MISSING__' }
else { $item=Get-ItemProperty -LiteralPath $path -ErrorAction Stop; $p=$item.PSObject.Properties[$name]; if($null -eq $p){$name+'=__MISSING__'}elseif($null -eq $p.Value){$name+'=__EMPTY__'}else{$name+'='+[string]$p.Value} }
`
	output, err := runPowerShell(script)
	if err != nil {
		return W13Input{}, []string{err.Error()}
	}
	return W13Input{RegistryEvidence: output}, nil
}

func evalW13(input W13Input) CheckResult {
	value := strings.TrimSpace(strings.TrimPrefix(input.RegistryEvidence, "LimitBlankPasswordUse="))
	if value == "" {
		return interviewResult("빈 암호 사용 제한 정책을 수집할 수 없습니다.", input.RegistryEvidence)
	}
	if value == "__MISSING__" || value == "__EMPTY__" {
		return interviewResult("빈 암호 사용 제한 정책의 유효 기본값을 확인할 수 없습니다.", input.RegistryEvidence)
	}
	if value == "1" {
		return goodResult("LimitBlankPasswordUse=1, 빈 암호 사용 제한이 사용입니다.", input.RegistryEvidence)
	}
	return vulnerableResult("LimitBlankPasswordUse="+value, input.RegistryEvidence, input.RegistryEvidence)
}
