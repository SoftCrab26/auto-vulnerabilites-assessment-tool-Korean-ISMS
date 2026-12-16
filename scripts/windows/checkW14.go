package main

type W14Input struct {
	RegFDenyTSConnections string
	RemoteDesktopUsers    string
	Secpol                string
}

func checkW14(ctx ScanContext) CheckResult {
	const code = "W-14"
	const description = "원격터미널 접속 가능한 사용자 그룹 제한"
	input, hasData, err := loadW14Input(ctx)
	return newCheckResultBuilder(evalW14(input)).
		withError(err, hasData).
		withCheck(code, description).
		build()
}

func loadW14Input(ctx ScanContext) (W14Input, bool, error) {
	var input W14Input
	var err error
	hasData := false
	if output, commandErr := runPowerShell(`
$ErrorActionPreference='Stop'; $path='HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'; $name='fDenyTSConnections'
if(-not(Test-Path -LiteralPath $path -ErrorAction Stop)){'__MISSING__'}else{$item=Get-ItemProperty -LiteralPath $path -ErrorAction Stop;$p=$item.PSObject.Properties[$name];if($null -eq $p){'__MISSING__'}elseif($null -eq $p.Value){'__EMPTY__'}else{[string]$p.Value}}
`); commandErr != nil {
		err = appendError(err, commandErr)
	} else {
		input.RegFDenyTSConnections = output
		hasData = true
	}
	if output, commandErr := runPowerShell(`
$ErrorActionPreference='Stop'
if (Get-Command Get-LocalGroupMember -ErrorAction SilentlyContinue) { Get-LocalGroupMember -SID 'S-1-5-32-555' | ForEach-Object { $_.Name + '|' + $_.SID.Value } }
`); commandErr != nil {
		err = appendError(err, commandErr)
	} else {
		input.RemoteDesktopUsers = output
		hasData = true
	}
	if output, commandErr := runPowerShell(`
$ErrorActionPreference='Stop'; $path=Join-Path $env:TEMP ('secuwow-w14-'+[guid]::NewGuid().ToString()+'.inf')
try { secedit.exe /export /cfg $path /areas SECURITYPOLICY USER_RIGHTS /quiet | Out-Null; Get-Content -LiteralPath $path -Raw -ErrorAction Stop }
finally { if(Test-Path -LiteralPath $path){Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue} }
`); commandErr != nil {
		err = appendError(err, commandErr)
	} else {
		input.Secpol = output
		hasData = true
	}
	return input, hasData, err
}

func evalW14(input W14Input) CheckResult {
	rawConfig := buildRawConfig("reg.fDenyTSConnections", input.RegFDenyTSConnections, "remoteDesktopUsers", input.RemoteDesktopUsers, "secpol", input.Secpol)
	processed := buildRawConfig("fDenyTSConnections", input.RegFDenyTSConnections, "remoteDesktopUsers", input.RemoteDesktopUsers, "SeRemoteInteractiveLogonRight", policyValue(input.Secpol, "SeRemoteInteractiveLogonRight"))
	if input.RegFDenyTSConnections == "1" {
		return goodResult(processed, rawConfig)
	}
	if len(nonEmptyLines(input.RemoteDesktopUsers)) == 0 && input.RegFDenyTSConnections == "0" {
		return goodResult(processed, rawConfig)
	}
	return interviewResult(processed, rawConfig)
}
