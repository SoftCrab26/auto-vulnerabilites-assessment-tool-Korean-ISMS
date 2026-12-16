package main

type W28Input struct {
	ServiceTermService    string
	RegMinEncryptionLevel string
}

func checkW28(ctx ScanContext) CheckResult {
	const code = "W-28"
	const description = "터미널 서비스 암호화 수준 설정"
	input, hasData, err := loadW28Input(ctx)
	return newCheckResultBuilder(evalW28(input)).
		withError(err, hasData).
		withCheck(code, description).
		build()
}

func loadW28Input(ctx ScanContext) (W28Input, bool, error) {
	var input W28Input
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
$ErrorActionPreference='Stop'; $path='HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'; $name='MinEncryptionLevel'
if(-not(Test-Path -LiteralPath $path -ErrorAction Stop)){'__MISSING__'}else{$item=Get-ItemProperty -LiteralPath $path -ErrorAction Stop;$p=$item.PSObject.Properties[$name];if($null -eq $p){'__MISSING__'}elseif($null -eq $p.Value){'__EMPTY__'}else{[string]$p.Value}}
`); commandErr != nil {
		err = appendError(err, commandErr)
	} else {
		input.RegMinEncryptionLevel = output
		hasData = true
	}
	return input, hasData, err
}

func evalW28(input W28Input) CheckResult {
	rawConfig := buildRawConfig("service.TermService", input.ServiceTermService, "reg.minEncryptionLevel", input.RegMinEncryptionLevel)
	processed := buildRawConfig("service.TermService", input.ServiceTermService, "MinEncryptionLevel", input.RegMinEncryptionLevel)
	if isDisabled(input.ServiceTermService) {
		return goodResult(processed, rawConfig)
	}
	if registryMissing(input.RegMinEncryptionLevel) {
		return interviewResult(processed, rawConfig)
	}
	if intValue(input.RegMinEncryptionLevel, -1) >= 2 {
		return goodResult(processed, rawConfig)
	}
	return vulnerableResult(processed, "MinEncryptionLevel="+input.RegMinEncryptionLevel, rawConfig)
}
