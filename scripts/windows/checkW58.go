package main

import "strings"

type W58Input struct {
	ProfileAcl string
}

func checkW58(ctx ScanContext) CheckResult {
	const code = "W-58"
	const description = "사용자별 홈 디렉터리 권한 설정"
	input, hasData, err := loadW58Input(ctx)
	return newCheckResultBuilder(evalW58(input)).
		withError(err, hasData).
		withCheck(code, description).
		build()
}

func loadW58Input(ctx ScanContext) (W58Input, bool, error) {
	var input W58Input
	var err error
	hasData := false
	if output, commandErr := runPowerShell(`
$ErrorActionPreference='Stop'
Get-ChildItem (Join-Path $env:SystemDrive 'Users') -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -notin @('Public', 'Default', 'Default User', 'All Users') } | ForEach-Object { $name = $_.FullName; (Get-Acl -LiteralPath $name).Access | ForEach-Object { $name + '|' + $_.IdentityReference.Value + '|' + $_.FileSystemRights } }
`); commandErr != nil {
		err = appendError(err, commandErr)
	} else {
		input.ProfileAcl = output
		hasData = true
	}
	return input, hasData, err
}

func evalW58(input W58Input) CheckResult {
	rawConfig := buildRawConfig("profileAcl", input.ProfileAcl)
	processed := "profileAcl=" + input.ProfileAcl
	acl := strings.ToLower(input.ProfileAcl)
	if acl == "" {
		return interviewResult(processed, rawConfig)
	}
	if strings.Contains(acl, "|everyone|") || strings.Contains(acl, "|모든 사용자|") {
		var vulnerableLines []string
		for _, line := range nonEmptyLines(input.ProfileAcl) {
			lower := strings.ToLower(line)
			if strings.Contains(lower, "|everyone|") || strings.Contains(lower, "|모든 사용자|") {
				vulnerableLines = append(vulnerableLines, line)
			}
		}
		return vulnerableResult(processed, strings.Join(vulnerableLines, "\n"), rawConfig)
	}
	return goodResult(processed, rawConfig)
}
