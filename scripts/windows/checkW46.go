package main

import "strings"

type W46Input struct {
	SamAcl string
}

func checkW46(ctx ScanContext) CheckResult {
	const code = "W-46"
	const description = "SAM 파일 접근 통제 설정"
	input, hasData, err := loadW46Input(ctx)
	return newCheckResultBuilder(evalW46(input)).
		withError(err, hasData).
		withCheck(code, description).
		build()
}

func loadW46Input(ctx ScanContext) (W46Input, bool, error) {
	var input W46Input
	var err error
	hasData := false
	if output, commandErr := runPowerShell(`
$ErrorActionPreference='Stop'
$path = Join-Path $env:SystemRoot 'System32\config\SAM'; (Get-Acl -LiteralPath $path).Access | ForEach-Object { $_.IdentityReference.Value + '|' + $_.FileSystemRights + '|' + $_.AccessControlType }
`); commandErr != nil {
		err = appendError(err, commandErr)
	} else {
		input.SamAcl = output
		hasData = true
	}
	return input, hasData, err
}

func evalW46(input W46Input) CheckResult {
	rawConfig := buildRawConfig("samAcl", input.SamAcl)
	processed := "samAcl=" + input.SamAcl
	var vulnerableLines []string
	for _, line := range nonEmptyLines(input.SamAcl) {
		identity := strings.ToLower(strings.TrimSpace(strings.SplitN(line, "|", 2)[0]))
		if identity == "everyone" || identity == "모든 사용자" || identity == "s-1-1-0" || strings.HasSuffix(identity, `\users`) || strings.HasSuffix(identity, `\사용자`) {
			vulnerableLines = append(vulnerableLines, line)
		}
	}
	if len(vulnerableLines) > 0 {
		return vulnerableResult(processed, strings.Join(vulnerableLines, "\n"), rawConfig)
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
		return goodResult(processed, rawConfig)
	}
	return interviewResult(processed, rawConfig)
}
