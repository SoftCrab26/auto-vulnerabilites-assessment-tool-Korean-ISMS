package main

type W50Input struct {
	RegCrashOnAuditFail string
}

func checkW50(ctx ScanContext) CheckResult {
	const code = "W-50"
	const description = "보안 감사를 로그할 수 없는 경우 즉시 시스템 종료"
	input, hasData, err := loadW50Input(ctx)
	return newCheckResultBuilder(evalW50(input)).
		withError(err, hasData).
		withCheck(code, description).
		build()
}

func loadW50Input(ctx ScanContext) (W50Input, bool, error) {
	var input W50Input
	var err error
	hasData := false
	if output, commandErr := runPowerShell(`
$ErrorActionPreference='Stop'; $path='HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; $name='CrashOnAuditFail'
if(-not(Test-Path -LiteralPath $path -ErrorAction Stop)){'__MISSING__'}else{$item=Get-ItemProperty -LiteralPath $path -ErrorAction Stop;$p=$item.PSObject.Properties[$name];if($null -eq $p){'__MISSING__'}elseif($null -eq $p.Value){'__EMPTY__'}else{[string]$p.Value}}
`); commandErr != nil {
		err = appendError(err, commandErr)
	} else {
		input.RegCrashOnAuditFail = output
		hasData = true
	}
	return input, hasData, err
}

func evalW50(input W50Input) CheckResult {
	rawConfig := buildRawConfig("reg.crashOnAuditFail", input.RegCrashOnAuditFail)
	processed := "CrashOnAuditFail=" + input.RegCrashOnAuditFail
	if registryNotSet(input.RegCrashOnAuditFail) {
		return goodResult(processed, rawConfig)
	}
	if input.RegCrashOnAuditFail == "0" {
		return goodResult(processed, rawConfig)
	}
	return vulnerableResult(processed, processed, rawConfig)
}
