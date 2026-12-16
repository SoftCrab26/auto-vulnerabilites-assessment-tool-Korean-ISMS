package main

type W59Input struct {
	RegLmCompatibilityLevel string
	Os                      string
}

func checkW59(ctx ScanContext) CheckResult {
	const code = "W-59"
	const description = "LAN Manager 인증 수준"
	input, hasData, err := loadW59Input(ctx)
	return newCheckResultBuilder(evalW59(input)).
		withError(err, hasData).
		withCheck(code, description).
		build()
}

func loadW59Input(ctx ScanContext) (W59Input, bool, error) {
	var input W59Input
	var err error
	hasData := false
	if output, commandErr := runPowerShell(`
$ErrorActionPreference='Stop'; $path='HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; $name='LmCompatibilityLevel'
if(-not(Test-Path -LiteralPath $path -ErrorAction Stop)){'__MISSING__'}else{$item=Get-ItemProperty -LiteralPath $path -ErrorAction Stop;$p=$item.PSObject.Properties[$name];if($null -eq $p){'__MISSING__'}elseif($null -eq $p.Value){'__EMPTY__'}else{[string]$p.Value}}
`); commandErr != nil {
		err = appendError(err, commandErr)
	} else {
		input.RegLmCompatibilityLevel = output
		hasData = true
	}
	if output, commandErr := runPowerShell(`
$ErrorActionPreference='Stop'
Get-CimInstance Win32_OperatingSystem | ForEach-Object { $_.Caption + '|' + $_.Version + '|' + $_.BuildNumber }
`); commandErr != nil {
		err = appendError(err, commandErr)
	} else {
		input.Os = output
		hasData = true
	}
	return input, hasData, err
}

func evalW59(input W59Input) CheckResult {
	rawConfig := buildRawConfig("reg.lmCompatibilityLevel", input.RegLmCompatibilityLevel, "os", input.Os)
	processed := buildRawConfig("LmCompatibilityLevel", input.RegLmCompatibilityLevel, "os", input.Os)
	if registryMissing(input.RegLmCompatibilityLevel) {
		if versionAtLeast(input.Os, 10) {
			return goodResult(processed, rawConfig)
		}
		return interviewResult(processed, rawConfig)
	}
	if intValue(input.RegLmCompatibilityLevel, -1) >= 3 {
		return goodResult(processed, rawConfig)
	}
	return vulnerableResult(processed, "LmCompatibilityLevel="+input.RegLmCompatibilityLevel, rawConfig)
}
