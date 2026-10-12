package main

type W51Input struct {
	RegRestrictAnonymous string
}

func checkW51(ctx ScanContext) CheckResult {
	const code = "W-51"
	const description = "SAM 계정과 공유의 익명 열거 허용 안 함"
	input, errs := loadW51Input(ctx)
	result := evalW51(input)
	result.Code = code
	result.Description = description
	return resultWithErrors(result, errs)
}

func loadW51Input(ctx ScanContext) (W51Input, []string) {
	var input W51Input
	var errs []string
	if output, err := runPowerShell(`
$ErrorActionPreference='Stop'; $path='HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; $name='RestrictAnonymous'
if(-not(Test-Path -LiteralPath $path -ErrorAction Stop)){'__MISSING__'}else{$item=Get-ItemProperty -LiteralPath $path -ErrorAction Stop;$p=$item.PSObject.Properties[$name];if($null -eq $p){'__MISSING__'}elseif($null -eq $p.Value){'__EMPTY__'}else{[string]$p.Value}}
`); err != nil {
		errs = append(errs, err.Error())
	} else {
		input.RegRestrictAnonymous = output
	}
	return input, errs
}

func evalW51(input W51Input) CheckResult {
	rawConfig := buildRawConfig("reg.restrictAnonymous", input.RegRestrictAnonymous)
	if intValue(input.RegRestrictAnonymous, 0) >= 1 {
		return goodResult("SAM 계정과 공유의 익명 열거가 제한됩니다.", rawConfig)
	}
	return vulnerableResult("RestrictAnonymous="+input.RegRestrictAnonymous, "RestrictAnonymous="+input.RegRestrictAnonymous, rawConfig)
}
