package main

type W36Input struct {
	ServiceTermService string
	RegMaxIdleTime     string
}

func checkW36(ctx ScanContext) CheckResult {
	const code = "W-36"
	const description = "원격터미널 접속 타임아웃 설정"
	input, hasData, err := loadW36Input(ctx)
	return newCheckResultBuilder(evalW36(input)).
		withError(err, hasData).
		withCheck(code, description).
		build()
}

func loadW36Input(ctx ScanContext) (W36Input, bool, error) {
	var input W36Input
	var err error
	hasData := false
	if ctx.ServiceErr != nil {
		err = appendError(err, ctx.ServiceErr)
	} else if service, ok := windowsService(ctx.Services, "TermService"); ok {
		input.ServiceTermService = serviceEvidence(service)
		hasData = true
	} else {
		input.ServiceTermService = "NOT_INSTALLED"
		hasData = true
	}
	if output, commandErr := runPowerShell(`
$ErrorActionPreference='Stop'; $path='HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'; $name='MaxIdleTime'
if(-not(Test-Path -LiteralPath $path -ErrorAction Stop)){'__MISSING__'}else{$item=Get-ItemProperty -LiteralPath $path -ErrorAction Stop;$p=$item.PSObject.Properties[$name];if($null -eq $p){'__MISSING__'}elseif($null -eq $p.Value){'__EMPTY__'}else{[string]$p.Value}}
`); commandErr != nil {
		err = appendError(err, commandErr)
	} else {
		input.RegMaxIdleTime = output
		hasData = true
	}
	return input, hasData, err
}

func evalW36(input W36Input) CheckResult {
	rawConfig := buildRawConfig("service.TermService", input.ServiceTermService, "reg.maxIdleTime", input.RegMaxIdleTime)
	processed := buildRawConfig("service.TermService", input.ServiceTermService, "MaxIdleTime", input.RegMaxIdleTime)
	if isDisabled(input.ServiceTermService) {
		return goodResult(processed, rawConfig)
	}
	value := intValue(input.RegMaxIdleTime, -1)
	if value > 0 && value <= 1800000 {
		return goodResult(processed, rawConfig)
	}
	return vulnerableResult(processed, "MaxIdleTime="+input.RegMaxIdleTime, rawConfig)
}
