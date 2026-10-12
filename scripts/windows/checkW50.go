package main

type W50Input struct {
	RegCrashOnAuditFail string
}

func checkW50(ctx ScanContext) CheckResult {
	const code = "W-50"
	const description = "보안 감사를 로그할 수 없는 경우 즉시 시스템 종료"
	input, errs := loadW50Input(ctx)
	result := evalW50(input)
	result.Code = code
	result.Description = description
	return resultWithErrors(result, errs)
}

func loadW50Input(ctx ScanContext) (W50Input, []string) {
	var input W50Input
	var errs []string
	if output, err := runPowerShell(`
$ErrorActionPreference='Stop'; $path='HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; $name='CrashOnAuditFail'
if(-not(Test-Path -LiteralPath $path -ErrorAction Stop)){'__MISSING__'}else{$item=Get-ItemProperty -LiteralPath $path -ErrorAction Stop;$p=$item.PSObject.Properties[$name];if($null -eq $p){'__MISSING__'}elseif($null -eq $p.Value){'__EMPTY__'}else{[string]$p.Value}}
`); err != nil {
		errs = append(errs, err.Error())
	} else {
		input.RegCrashOnAuditFail = output
	}
	return input, errs
}

func evalW50(input W50Input) CheckResult {
	rawConfig := buildRawConfig("reg.crashOnAuditFail", input.RegCrashOnAuditFail)
	if registryNotSet(input.RegCrashOnAuditFail) {
		return goodResult("보안 감사 기록 불가 시 즉시 종료 정책의 기본값(사용 안 함)이 적용됩니다.", rawConfig)
	}
	if input.RegCrashOnAuditFail == "0" {
		return goodResult("보안 감사 기록 불가 시 즉시 종료가 사용 안 함입니다.", rawConfig)
	}
	return vulnerableResult("CrashOnAuditFail="+input.RegCrashOnAuditFail, "CrashOnAuditFail="+input.RegCrashOnAuditFail, rawConfig)
}
