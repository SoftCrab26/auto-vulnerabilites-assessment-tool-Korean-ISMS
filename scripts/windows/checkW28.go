package main

type W28Input struct {
	ServiceTermService    string
	RegMinEncryptionLevel string
}

func checkW28(ctx ScanContext) CheckResult {
	const code = "W-28"
	const description = "터미널 서비스 암호화 수준 설정"
	input, errs := loadW28Input(ctx)
	result := evalW28(input)
	result.Code = code
	result.Description = description
	return resultWithErrors(result, errs)
}

func loadW28Input(ctx ScanContext) (W28Input, []string) {
	var input W28Input
	var errs []string
	if ctx.ServiceErr != nil {
		errs = append(errs, ctx.ServiceErr.Error())
	} else if service, ok := windowsService(ctx.Services, "TermService"); ok {
		input.ServiceTermService = serviceEvidence(service)
	} else {
		input.ServiceTermService = "NOT_INSTALLED"
	}
	if output, err := runPowerShell(`
$ErrorActionPreference='Stop'; $path='HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'; $name='MinEncryptionLevel'
if(-not(Test-Path -LiteralPath $path -ErrorAction Stop)){'__MISSING__'}else{$item=Get-ItemProperty -LiteralPath $path -ErrorAction Stop;$p=$item.PSObject.Properties[$name];if($null -eq $p){'__MISSING__'}elseif($null -eq $p.Value){'__EMPTY__'}else{[string]$p.Value}}
`); err != nil {
		errs = append(errs, err.Error())
	} else {
		input.RegMinEncryptionLevel = output
	}
	return input, errs
}

func evalW28(input W28Input) CheckResult {
	rawConfig := buildRawConfig("service.TermService", input.ServiceTermService, "reg.minEncryptionLevel", input.RegMinEncryptionLevel)
	if isDisabled(input.ServiceTermService) {
		return goodResult("원격 데스크톱 서비스를 사용하지 않습니다.", rawConfig)
	}
	if registryMissing(input.RegMinEncryptionLevel) {
		return interviewResult("원격 데스크톱 암호화 수준의 유효 설정을 확인할 수 없습니다.", rawConfig)
	}
	if intValue(input.RegMinEncryptionLevel, -1) >= 2 {
		return goodResult("터미널 서비스 암호화 수준이 중간 이상입니다.", rawConfig)
	}
	return vulnerableResult("MinEncryptionLevel="+input.RegMinEncryptionLevel, "MinEncryptionLevel="+input.RegMinEncryptionLevel, rawConfig)
}
