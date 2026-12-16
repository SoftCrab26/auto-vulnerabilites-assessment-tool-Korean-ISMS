package main

type W35Input struct {
	OdbcDSN string
}

func checkW35(ctx ScanContext) CheckResult {
	const code = "W-35"
	const description = "불필요한 ODBC/OLE-DB 데이터 소스와 드라이브 제거"
	input, hasData, err := loadW35Input(ctx)
	return newCheckResultBuilder(evalW35(input)).
		withError(err, hasData).
		withCheck(code, description).
		build()
}

func loadW35Input(ctx ScanContext) (W35Input, bool, error) {
	var input W35Input
	var err error
	hasData := false
	if output, commandErr := runPowerShell(`
$ErrorActionPreference='Stop'
Get-ItemProperty 'HKLM:\SOFTWARE\ODBC\ODBC.INI\ODBC Data Sources' -ErrorAction SilentlyContinue | Select-Object -ExpandProperty PSObject | Select-Object -ExpandProperty Properties | Where-Object { $_.Name -notmatch '^PS' } | ForEach-Object { $_.Name + '|' + $_.Value }
`); commandErr != nil {
		err = appendError(err, commandErr)
	} else {
		input.OdbcDSN = output
		hasData = true
	}
	return input, hasData, err
}

func evalW35(input W35Input) CheckResult {
	rawConfig := buildRawConfig("odbcDSN", input.OdbcDSN)
	if len(nonEmptyLines(input.OdbcDSN)) == 0 {
		return goodResult("odbcDSN=<empty>", rawConfig)
	}
	return interviewResult(input.OdbcDSN, rawConfig)
}
