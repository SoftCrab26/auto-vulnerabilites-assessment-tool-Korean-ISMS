package main

import "strings"

type W57Input struct {
	RegLegalNoticeCaption string
	RegLegalNoticeText    string
}

func checkW57(ctx ScanContext) CheckResult {
	const code = "W-57"
	const description = "로그온 시 경고 메시지 설정"
	input, hasData, err := loadW57Input(ctx)
	return newCheckResultBuilder(evalW57(input)).
		withError(err, hasData).
		withCheck(code, description).
		build()
}

func loadW57Input(ctx ScanContext) (W57Input, bool, error) {
	var input W57Input
	var err error
	hasData := false
	if output, commandErr := runPowerShell(`
$ErrorActionPreference='Stop'; $path='HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'; $name='LegalNoticeCaption'
if(-not(Test-Path -LiteralPath $path -ErrorAction Stop)){'__MISSING__'}else{$item=Get-ItemProperty -LiteralPath $path -ErrorAction Stop;$p=$item.PSObject.Properties[$name];if($null -eq $p){'__MISSING__'}elseif($null -eq $p.Value){'__EMPTY__'}else{[string]$p.Value}}
`); commandErr != nil {
		err = appendError(err, commandErr)
	} else {
		input.RegLegalNoticeCaption = output
		hasData = true
	}
	if output, commandErr := runPowerShell(`
$ErrorActionPreference='Stop'; $path='HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'; $name='LegalNoticeText'
if(-not(Test-Path -LiteralPath $path -ErrorAction Stop)){'__MISSING__'}else{$item=Get-ItemProperty -LiteralPath $path -ErrorAction Stop;$p=$item.PSObject.Properties[$name];if($null -eq $p){'__MISSING__'}elseif($null -eq $p.Value){'__EMPTY__'}else{[string]$p.Value}}
`); commandErr != nil {
		err = appendError(err, commandErr)
	} else {
		input.RegLegalNoticeText = output
		hasData = true
	}
	return input, hasData, err
}

func evalW57(input W57Input) CheckResult {
	rawConfig := buildRawConfig("reg.legalNoticeCaption", input.RegLegalNoticeCaption, "reg.legalNoticeText", input.RegLegalNoticeText)
	processed := buildRawConfig("LegalNoticeCaption", input.RegLegalNoticeCaption, "LegalNoticeText", input.RegLegalNoticeText)
	if !registryNotSet(input.RegLegalNoticeCaption) && !registryNotSet(input.RegLegalNoticeText) {
		return goodResult(processed, rawConfig)
	}
	var vulnerableLines []string
	if registryNotSet(input.RegLegalNoticeCaption) {
		vulnerableLines = append(vulnerableLines, "LegalNoticeCaption="+input.RegLegalNoticeCaption)
	}
	if registryNotSet(input.RegLegalNoticeText) {
		vulnerableLines = append(vulnerableLines, "LegalNoticeText="+input.RegLegalNoticeText)
	}
	return vulnerableResult(processed, strings.Join(vulnerableLines, "\n"), rawConfig)
}
