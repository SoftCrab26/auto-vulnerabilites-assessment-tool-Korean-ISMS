package main

type W48Input struct {
	RegShutdownWithoutLogon string
}

func checkW48(ctx ScanContext) CheckResult {
	const code = "W-48"
	const description = "로그온하지 않고 시스템 종료 허용"
	input, errs := loadW48Input(ctx)
	result := evalW48(input)
	result.Code = code
	result.Description = description
	return resultWithErrors(result, errs)
}

func loadW48Input(ctx ScanContext) (W48Input, []string) {
	var input W48Input
	var errs []string
	if output, err := runPowerShell(`
$ErrorActionPreference='Stop'; $path='HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'; $name='ShutdownWithoutLogon'
if(-not(Test-Path -LiteralPath $path -ErrorAction Stop)){'__MISSING__'}else{$item=Get-ItemProperty -LiteralPath $path -ErrorAction Stop;$p=$item.PSObject.Properties[$name];if($null -eq $p){'__MISSING__'}elseif($null -eq $p.Value){'__EMPTY__'}else{[string]$p.Value}}
`); err != nil {
		errs = append(errs, err.Error())
	} else {
		input.RegShutdownWithoutLogon = output
	}
	return input, errs
}

func evalW48(input W48Input) CheckResult {
	rawConfig := buildRawConfig("reg.shutdownWithoutLogon", input.RegShutdownWithoutLogon)
	if input.RegShutdownWithoutLogon == "0" {
		return goodResult("로그온하지 않고 시스템 종료 허용이 사용 안 함입니다.", rawConfig)
	}
	return vulnerableResult("ShutdownWithoutLogon="+input.RegShutdownWithoutLogon, "ShutdownWithoutLogon="+input.RegShutdownWithoutLogon, rawConfig)
}
