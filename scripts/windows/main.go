package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
)

func main() {
	pause := flag.Bool("pause", false, "완료 후 Enter를 누를 때까지 콘솔을 유지합니다.")
	flag.Parse()

	outputDir := executableDirectory()
	hostname, err := os.Hostname()
	if err != nil {
		hostname = "unknown_host"
	}
	baseName := fmt.Sprintf("%s_%s", sanitizeFilename(hostname), sanitizeFilename(localIPv4()))

	logPath := filepath.Join(outputDir, baseName+".stdout.log")
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[WARN] 로그 파일을 열 수 없습니다: %v\n", err)
	}
	if logFile != nil {
		defer logFile.Close()
	}
	logger := scanLogger{file: logFile}
	logger.Printf("START: Windows assessment W-01 ~ W-64")
	logger.Printf("LOG: %s", logPath)

	ctx := ScanContext{}
	ctx.Services, ctx.ServiceErr = collectWindowsServices()
	if ctx.ServiceErr != nil {
		logger.Printf("서비스 수집 실패: %v", ctx.ServiceErr)
	} else {
		logger.Printf("서비스 수집 완료: %d개", len(ctx.Services))
	}
	results := allChecks(ctx)
	data, err := json.MarshalIndent(results, "", "  ")
	if err != nil {
		panic(err)
	}
	resultPath := filepath.Join(outputDir, baseName+".json")
	if err := os.WriteFile(resultPath, data, 0644); err != nil {
		panic(err)
	}

	counts := make(map[Status]int)
	uniqueErrors := make(map[string]bool)
	for _, result := range results {
		counts[result.Status]++
		if result.ErrMsg != "" {
			uniqueErrors[result.ErrMsg] = true
		}
	}
	logger.Printf("점검 완료: 양호 %d, 취약 %d, 확인 필요 %d, 비적용 %d, 오류 %d", counts[StatusGood], counts[StatusVulnerable], counts[StatusInterview], counts[StatusNotApplicable], counts[StatusError])
	logger.Printf("결과 파일: %s", resultPath)
	for message := range uniqueErrors {
		logger.Printf("오류 상세: %s", strings.ReplaceAll(message, "\n", " | "))
	}
	if *pause {
		fmt.Print("Enter를 누르면 종료합니다... ")
		_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
	}
}

func executableDirectory() string {
	executable, err := os.Executable()
	if err != nil {
		return "."
	}
	return filepath.Dir(executable)
}

func localIPv4() string {
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		return "unknown"
	}
	for _, address := range addresses {
		ipNetwork, ok := address.(*net.IPNet)
		if ok && !ipNetwork.IP.IsLoopback() && ipNetwork.IP.To4() != nil {
			return ipNetwork.IP.String()
		}
	}
	return "unknown"
}

func sanitizeFilename(value string) string {
	value = strings.ReplaceAll(value, " ", "_")
	return strings.ReplaceAll(value, ":", "_")
}
