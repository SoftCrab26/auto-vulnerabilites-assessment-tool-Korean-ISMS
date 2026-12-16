package main

type W51Input struct {
	RegRestrictAnonymous string
}

func checkW51(ctx ScanContext) CheckResult {
	const code = "W-51"
	const description = "SAM 계정과 공유의 익명 열거 허용 안 함"
	input, hasData, err := loadW51Input(ctx)
	return newCheckResultBuilder(evalW51(input)).
		withError(err, hasData).
		withCheck(code, description).
		build()
}

func loadW51Input(ctx ScanContext) (W51Input, bool, error) {
	var input W51Input
	var err error
	hasData := false
	if output, commandErr := runPowerShell(`
$ErrorActionPreference='Stop'; $path='HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; $name='RestrictAnonymous'
if(-not(Test-Path -LiteralPath $path -ErrorAction Stop)){'__MISSING__'}else{$item=Get-ItemProperty -LiteralPath $path -ErrorAction Stop;$p=$item.PSObject.Properties[$name];if($null -eq $p){'__MISSING__'}elseif($null -eq $p.Value){'__EMPTY__'}else{[string]$p.Value}}
`); commandErr != nil {
		err = appendError(err, commandErr)
	} else {
		input.RegRestrictAnonymous = output
		hasData = true
	}
	return input, hasData, err
}

func evalW51(input W51Input) CheckResult {
	rawConfig := buildRawConfig("reg.restrictAnonymous", input.RegRestrictAnonymous)
	processed := "RestrictAnonymous=" + input.RegRestrictAnonymous
	if intValue(input.RegRestrictAnonymous, 0) >= 1 {
		return goodResult(processed, rawConfig)
	}
	return vulnerableResult(processed, processed, rawConfig)
}
