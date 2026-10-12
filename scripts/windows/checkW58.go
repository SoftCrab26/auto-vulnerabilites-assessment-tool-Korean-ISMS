package main

import "strings"

type W58Input struct {
	ProfileAcl string
}

func checkW58(ctx ScanContext) CheckResult {
	const code = "W-58"
	const description = "사용자별 홈 디렉터리 권한 설정"
	input, errs := loadW58Input(ctx)
	result := evalW58(input)
	result.Code = code
	result.Description = description
	return resultWithErrors(result, errs)
}

func loadW58Input(ctx ScanContext) (W58Input, []string) {
	var input W58Input
	var errs []string
	if output, err := runPowerShell(`
$ErrorActionPreference='Stop'
Get-ChildItem (Join-Path $env:SystemDrive 'Users') -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -notin @('Public', 'Default', 'Default User', 'All Users') } | ForEach-Object { $name = $_.FullName; (Get-Acl -LiteralPath $name).Access | ForEach-Object { $name + '|' + $_.IdentityReference.Value + '|' + $_.FileSystemRights } }
`); err != nil {
		errs = append(errs, err.Error())
	} else {
		input.ProfileAcl = output
	}
	return input, errs
}

func evalW58(input W58Input) CheckResult {
	rawConfig := buildRawConfig("profileAcl", input.ProfileAcl)
	acl := strings.ToLower(input.ProfileAcl)
	if acl == "" {
		return interviewResult("사용자 홈 디렉터리 ACL을 수집할 수 없습니다.", rawConfig)
	}
	if strings.Contains(acl, "|everyone|") || strings.Contains(acl, "|모든 사용자|") {
		var vulnerableLines []string
		for _, line := range nonEmptyLines(input.ProfileAcl) {
			lower := strings.ToLower(line)
			if strings.Contains(lower, "|everyone|") || strings.Contains(lower, "|모든 사용자|") {
				vulnerableLines = append(vulnerableLines, line)
			}
		}
		return vulnerableResult("사용자 홈 디렉터리에 Everyone 권한이 있습니다.", strings.Join(vulnerableLines, "\n"), rawConfig)
	}
	return goodResult("사용자 홈 디렉터리 ACL에 Everyone이 확인되지 않았습니다.", rawConfig)
}
