package main

import (
	"encoding/json"
	"fmt"
	"strings"
)

type WindowsService struct {
	Name        string `json:"Name"`
	DisplayName string `json:"DisplayName"`
	State       string `json:"State"`
	StartMode   string `json:"StartMode"`
	PathName    string `json:"PathName"`
}

func (service WindowsService) IsRunning() bool {
	return strings.EqualFold(service.State, "Running")
}

func (service WindowsService) IsDisabled() bool {
	return strings.EqualFold(service.StartMode, "Disabled")
}

func collectWindowsServices() (map[string]WindowsService, error) {
	const script = `
$ErrorActionPreference = 'Stop'
$services = @(Get-CimInstance Win32_Service | Select-Object Name, DisplayName, State, StartMode, PathName)
ConvertTo-Json -InputObject $services -Compress
`

	raw, err := runPowerShell(script)
	if err != nil {
		return nil, fmt.Errorf("Windows service collection failed: %w", err)
	}
	return parseWindowsServices(raw)
}

func parseWindowsServices(raw string) (map[string]WindowsService, error) {
	var collected []WindowsService
	if err := json.Unmarshal([]byte(raw), &collected); err != nil {
		return nil, fmt.Errorf("invalid Windows service JSON: %w", err)
	}

	services := make(map[string]WindowsService, len(collected))
	for _, service := range collected {
		services[strings.ToLower(service.Name)] = service
	}
	return services, nil
}

func windowsService(services map[string]WindowsService, name string) (WindowsService, bool) {
	service, ok := services[strings.ToLower(name)]
	return service, ok
}

func serviceEvidence(service WindowsService) string {
	return service.State + "|" + service.StartMode
}

func activeWindowsServiceNames(nameValues ...string) []string {
	var active []string
	for index := 0; index+1 < len(nameValues); index += 2 {
		value := strings.ToLower(strings.TrimSpace(nameValues[index+1]))
		if value != "not_installed" && !strings.Contains(value, "stopped") && !strings.Contains(value, "disabled") {
			active = append(active, nameValues[index])
		}
	}
	return active
}
