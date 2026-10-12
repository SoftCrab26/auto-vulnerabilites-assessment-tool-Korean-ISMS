package main

import "strings"

type W43Input struct {
	EventLogAcl string
}

func checkW43(ctx ScanContext) CheckResult {
	const code = "W-43"
	const description = "이벤트 로그 파일 접근 통제 설정"
	input, errs := loadW43Input(ctx)
	result := evalW43(input)
	result.Code = code
	result.Description = description
	return resultWithErrors(result, errs)
}

func loadW43Input(ctx ScanContext) (W43Input, []string) {
	var input W43Input
	var errs []string
	if output, err := runPowerShell(`
$ErrorActionPreference='Stop'
foreach ($path in @(
    (Join-Path $env:SystemRoot 'System32\config'),
    (Join-Path $env:SystemRoot 'System32\LogFiles'),
    (Join-Path $env:SystemRoot 'System32\winevt\Logs')
  )) {
    if (Test-Path -LiteralPath $path) {
      (Get-Acl -LiteralPath $path).Access | ForEach-Object { $path + '|' + $_.IdentityReference.Value + '|' + $_.FileSystemRights + '|' + $_.AccessControlType }
    }
  }
`); err != nil {
		errs = append(errs, err.Error())
	} else {
		input.EventLogAcl = output
	}
	return input, errs
}

func evalW43(input W43Input) CheckResult {
	rawConfig := buildRawConfig("eventLogAcl", input.EventLogAcl)
	acl := strings.ToLower(input.EventLogAcl)
	if evidenceUnavailable(acl) {
		return interviewResult("이벤트 로그 디렉터리 ACL을 수집할 수 없습니다.", rawConfig)
	}
	if strings.Contains(acl, "|everyone|") || strings.Contains(acl, "|모든 사용자|") || strings.Contains(acl, "|s-1-1-0|") {
		var vulnerableLines []string
		for _, line := range nonEmptyLines(input.EventLogAcl) {
			lower := strings.ToLower(line)
			if strings.Contains(lower, "|everyone|") || strings.Contains(lower, "|모든 사용자|") || strings.Contains(lower, "|s-1-1-0|") {
				vulnerableLines = append(vulnerableLines, line)
			}
		}
		return vulnerableResult("이벤트 로그 디렉터리에 Everyone 권한이 있습니다.", strings.Join(vulnerableLines, "\n"), rawConfig)
	}
	return goodResult("이벤트 로그 디렉터리 ACL에 Everyone이 확인되지 않았습니다.", rawConfig)
}
