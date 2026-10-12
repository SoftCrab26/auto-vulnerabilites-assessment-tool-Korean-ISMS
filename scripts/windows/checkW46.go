package main

import "strings"

type W46Input struct {
	SamAcl string
}

func checkW46(ctx ScanContext) CheckResult {
	const code = "W-46"
	const description = "SAM 파일 접근 통제 설정"
	input, errs := loadW46Input(ctx)
	result := evalW46(input)
	result.Code = code
	result.Description = description
	return resultWithErrors(result, errs)
}

func loadW46Input(ctx ScanContext) (W46Input, []string) {
	var input W46Input
	var errs []string
	if output, err := runPowerShell(`
$ErrorActionPreference='Stop'
$path = Join-Path $env:SystemRoot 'System32\config\SAM'; (Get-Acl -LiteralPath $path).Access | ForEach-Object { $_.IdentityReference.Value + '|' + $_.FileSystemRights + '|' + $_.AccessControlType }
`); err != nil {
		errs = append(errs, err.Error())
	} else {
		input.SamAcl = output
	}
	return input, errs
}

func evalW46(input W46Input) CheckResult {
	rawConfig := buildRawConfig("samAcl", input.SamAcl)
	var vulnerableLines []string
	for _, line := range nonEmptyLines(input.SamAcl) {
		identity := strings.ToLower(strings.TrimSpace(strings.SplitN(line, "|", 2)[0]))
		if identity == "everyone" || identity == "모든 사용자" || identity == "s-1-1-0" || strings.HasSuffix(identity, `\users`) || strings.HasSuffix(identity, `\사용자`) {
			vulnerableLines = append(vulnerableLines, line)
		}
	}
	if len(vulnerableLines) > 0 {
		return vulnerableResult("SAM 파일 ACL에 일반 사용자 권한이 있습니다.", strings.Join(vulnerableLines, "\n"), rawConfig)
	}
	restricted := true
	aclLines := nonEmptyLines(input.SamAcl)
	if len(aclLines) == 0 {
		restricted = false
	}
	for _, line := range aclLines {
		parts := strings.Split(line, "|")
		if len(parts) < 3 {
			restricted = false
			break
		}
		identity := strings.ToLower(parts[0])
		if (!strings.Contains(identity, "system") && !strings.Contains(identity, "administrators")) || !strings.EqualFold(strings.TrimSpace(parts[1]), "FullControl") {
			restricted = false
			break
		}
	}
	if restricted {
		return goodResult("SAM 파일 ACL이 SYSTEM과 Administrators의 FullControl로만 제한됩니다.", rawConfig)
	}
	return interviewResult("SAM 파일 ACL을 수집했습니다. Administrator/System 외 모든 권한을 검토해야 합니다.", rawConfig)
}
