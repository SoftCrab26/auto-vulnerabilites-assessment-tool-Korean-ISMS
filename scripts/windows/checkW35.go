package main

type W35Input struct {
	OdbcDSN string
}

func checkW35(ctx ScanContext) CheckResult {
	const code = "W-35"
	const description = "불필요한 ODBC/OLE-DB 데이터 소스와 드라이브 제거"
	input, errs := loadW35Input(ctx)
	result := evalW35(input)
	result.Code = code
	result.Description = description
	return resultWithErrors(result, errs)
}

func loadW35Input(ctx ScanContext) (W35Input, []string) {
	var input W35Input
	var errs []string
	if output, err := runPowerShell(`
$ErrorActionPreference='Stop'
Get-ItemProperty 'HKLM:\SOFTWARE\ODBC\ODBC.INI\ODBC Data Sources' -ErrorAction SilentlyContinue | Select-Object -ExpandProperty PSObject | Select-Object -ExpandProperty Properties | Where-Object { $_.Name -notmatch '^PS' } | ForEach-Object { $_.Name + '|' + $_.Value }
`); err != nil {
		errs = append(errs, err.Error())
	} else {
		input.OdbcDSN = output
	}
	return input, errs
}

func evalW35(input W35Input) CheckResult {
	rawConfig := buildRawConfig("odbcDSN", input.OdbcDSN)
	if len(nonEmptyLines(input.OdbcDSN)) == 0 {
		return goodResult("시스템 DSN이 수집되지 않았습니다.", rawConfig)
	}
	return interviewResult("시스템 DSN 목록을 수집했습니다. 실제 사용하는 데이터 소스인지 확인해야 합니다.", rawConfig)
}
