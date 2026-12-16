package main

type W48Input struct {
	RegShutdownWithoutLogon string
}

func checkW48(ctx ScanContext) CheckResult {
	const code = "W-48"
	const description = "로그온하지 않고 시스템 종료 허용"
	input, hasData, err := loadW48Input(ctx)
	return newCheckResultBuilder(evalW48(input)).
		withError(err, hasData).
		withCheck(code, description).
		build()
}

func loadW48Input(ctx ScanContext) (W48Input, bool, error) {
	var input W48Input
	var err error
	hasData := false
	if output, commandErr := runPowerShell(`
$ErrorActionPreference='Stop'; $path='HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'; $name='ShutdownWithoutLogon'
if(-not(Test-Path -LiteralPath $path -ErrorAction Stop)){'__MISSING__'}else{$item=Get-ItemProperty -LiteralPath $path -ErrorAction Stop;$p=$item.PSObject.Properties[$name];if($null -eq $p){'__MISSING__'}elseif($null -eq $p.Value){'__EMPTY__'}else{[string]$p.Value}}
`); commandErr != nil {
		err = appendError(err, commandErr)
	} else {
		input.RegShutdownWithoutLogon = output
		hasData = true
	}
	return input, hasData, err
}

func evalW48(input W48Input) CheckResult {
	rawConfig := buildRawConfig("reg.shutdownWithoutLogon", input.RegShutdownWithoutLogon)
	processed := "ShutdownWithoutLogon=" + input.RegShutdownWithoutLogon
	if input.RegShutdownWithoutLogon == "0" {
		return goodResult(processed, rawConfig)
	}
	return vulnerableResult(processed, processed, rawConfig)
}
