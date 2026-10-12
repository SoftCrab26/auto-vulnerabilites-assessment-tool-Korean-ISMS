package main

import "strings"

type W18Input struct {
	ServiceAlerter        string
	ServiceWuauserv       string
	ServiceClipSrv        string
	ServiceBrowser        string
	ServiceCryptSvc       string
	ServiceDhcp           string
	ServiceTrkWks         string
	ServiceTrkSrv         string
	ServiceDnscache       string
	ServiceWerSvc         string
	ServiceHidserv        string
	ServiceImapiService   string
	ServiceIrmon          string
	ServiceMessenger      string
	ServiceMnmsrvc        string
	ServiceWmdmPmSN       string
	ServiceSpooler        string
	ServiceRemoteRegistry string
	ServiceSimpTcp        string
	ServiceSSDPSRV        string
	ServiceWZCSVC         string
	ServiceWlanSvc        string
}

func checkW18(ctx ScanContext) CheckResult {
	const code = "W-18"
	const description = "불필요한 서비스 제거"
	input, errs := loadW18Input(ctx)
	result := evalW18(input)
	result.Code = code
	result.Description = description
	return resultWithErrors(result, errs)
}

func loadW18Input(ctx ScanContext) (W18Input, []string) {
	var input W18Input
	var errs []string
	if ctx.ServiceErr != nil {
		errs = append(errs, ctx.ServiceErr.Error())
	} else if service, ok := windowsService(ctx.Services, "Alerter"); ok {
		input.ServiceAlerter = serviceEvidence(service)
	} else {
		input.ServiceAlerter = "NOT_INSTALLED"
	}
	if ctx.ServiceErr != nil {
		errs = append(errs, ctx.ServiceErr.Error())
	} else if service, ok := windowsService(ctx.Services, "wuauserv"); ok {
		input.ServiceWuauserv = serviceEvidence(service)
	} else {
		input.ServiceWuauserv = "NOT_INSTALLED"
	}
	if ctx.ServiceErr != nil {
		errs = append(errs, ctx.ServiceErr.Error())
	} else if service, ok := windowsService(ctx.Services, "ClipSrv"); ok {
		input.ServiceClipSrv = serviceEvidence(service)
	} else {
		input.ServiceClipSrv = "NOT_INSTALLED"
	}
	if ctx.ServiceErr != nil {
		errs = append(errs, ctx.ServiceErr.Error())
	} else if service, ok := windowsService(ctx.Services, "Browser"); ok {
		input.ServiceBrowser = serviceEvidence(service)
	} else {
		input.ServiceBrowser = "NOT_INSTALLED"
	}
	if ctx.ServiceErr != nil {
		errs = append(errs, ctx.ServiceErr.Error())
	} else if service, ok := windowsService(ctx.Services, "CryptSvc"); ok {
		input.ServiceCryptSvc = serviceEvidence(service)
	} else {
		input.ServiceCryptSvc = "NOT_INSTALLED"
	}
	if ctx.ServiceErr != nil {
		errs = append(errs, ctx.ServiceErr.Error())
	} else if service, ok := windowsService(ctx.Services, "Dhcp"); ok {
		input.ServiceDhcp = serviceEvidence(service)
	} else {
		input.ServiceDhcp = "NOT_INSTALLED"
	}
	if ctx.ServiceErr != nil {
		errs = append(errs, ctx.ServiceErr.Error())
	} else if service, ok := windowsService(ctx.Services, "TrkWks"); ok {
		input.ServiceTrkWks = serviceEvidence(service)
	} else {
		input.ServiceTrkWks = "NOT_INSTALLED"
	}
	if ctx.ServiceErr != nil {
		errs = append(errs, ctx.ServiceErr.Error())
	} else if service, ok := windowsService(ctx.Services, "TrkSrv"); ok {
		input.ServiceTrkSrv = serviceEvidence(service)
	} else {
		input.ServiceTrkSrv = "NOT_INSTALLED"
	}
	if ctx.ServiceErr != nil {
		errs = append(errs, ctx.ServiceErr.Error())
	} else if service, ok := windowsService(ctx.Services, "Dnscache"); ok {
		input.ServiceDnscache = serviceEvidence(service)
	} else {
		input.ServiceDnscache = "NOT_INSTALLED"
	}
	if ctx.ServiceErr != nil {
		errs = append(errs, ctx.ServiceErr.Error())
	} else if service, ok := windowsService(ctx.Services, "WerSvc"); ok {
		input.ServiceWerSvc = serviceEvidence(service)
	} else {
		input.ServiceWerSvc = "NOT_INSTALLED"
	}
	if ctx.ServiceErr != nil {
		errs = append(errs, ctx.ServiceErr.Error())
	} else if service, ok := windowsService(ctx.Services, "hidserv"); ok {
		input.ServiceHidserv = serviceEvidence(service)
	} else {
		input.ServiceHidserv = "NOT_INSTALLED"
	}
	if ctx.ServiceErr != nil {
		errs = append(errs, ctx.ServiceErr.Error())
	} else if service, ok := windowsService(ctx.Services, "ImapiService"); ok {
		input.ServiceImapiService = serviceEvidence(service)
	} else {
		input.ServiceImapiService = "NOT_INSTALLED"
	}
	if ctx.ServiceErr != nil {
		errs = append(errs, ctx.ServiceErr.Error())
	} else if service, ok := windowsService(ctx.Services, "Irmon"); ok {
		input.ServiceIrmon = serviceEvidence(service)
	} else {
		input.ServiceIrmon = "NOT_INSTALLED"
	}
	if ctx.ServiceErr != nil {
		errs = append(errs, ctx.ServiceErr.Error())
	} else if service, ok := windowsService(ctx.Services, "Messenger"); ok {
		input.ServiceMessenger = serviceEvidence(service)
	} else {
		input.ServiceMessenger = "NOT_INSTALLED"
	}
	if ctx.ServiceErr != nil {
		errs = append(errs, ctx.ServiceErr.Error())
	} else if service, ok := windowsService(ctx.Services, "mnmsrvc"); ok {
		input.ServiceMnmsrvc = serviceEvidence(service)
	} else {
		input.ServiceMnmsrvc = "NOT_INSTALLED"
	}
	if ctx.ServiceErr != nil {
		errs = append(errs, ctx.ServiceErr.Error())
	} else if service, ok := windowsService(ctx.Services, "WmdmPmSN"); ok {
		input.ServiceWmdmPmSN = serviceEvidence(service)
	} else {
		input.ServiceWmdmPmSN = "NOT_INSTALLED"
	}
	if ctx.ServiceErr != nil {
		errs = append(errs, ctx.ServiceErr.Error())
	} else if service, ok := windowsService(ctx.Services, "Spooler"); ok {
		input.ServiceSpooler = serviceEvidence(service)
	} else {
		input.ServiceSpooler = "NOT_INSTALLED"
	}
	if ctx.ServiceErr != nil {
		errs = append(errs, ctx.ServiceErr.Error())
	} else if service, ok := windowsService(ctx.Services, "RemoteRegistry"); ok {
		input.ServiceRemoteRegistry = serviceEvidence(service)
	} else {
		input.ServiceRemoteRegistry = "NOT_INSTALLED"
	}
	if ctx.ServiceErr != nil {
		errs = append(errs, ctx.ServiceErr.Error())
	} else if service, ok := windowsService(ctx.Services, "SimpTcp"); ok {
		input.ServiceSimpTcp = serviceEvidence(service)
	} else {
		input.ServiceSimpTcp = "NOT_INSTALLED"
	}
	if ctx.ServiceErr != nil {
		errs = append(errs, ctx.ServiceErr.Error())
	} else if service, ok := windowsService(ctx.Services, "SSDPSRV"); ok {
		input.ServiceSSDPSRV = serviceEvidence(service)
	} else {
		input.ServiceSSDPSRV = "NOT_INSTALLED"
	}
	if ctx.ServiceErr != nil {
		errs = append(errs, ctx.ServiceErr.Error())
	} else if service, ok := windowsService(ctx.Services, "WZCSVC"); ok {
		input.ServiceWZCSVC = serviceEvidence(service)
	} else {
		input.ServiceWZCSVC = "NOT_INSTALLED"
	}
	if ctx.ServiceErr != nil {
		errs = append(errs, ctx.ServiceErr.Error())
	} else if service, ok := windowsService(ctx.Services, "WlanSvc"); ok {
		input.ServiceWlanSvc = serviceEvidence(service)
	} else {
		input.ServiceWlanSvc = "NOT_INSTALLED"
	}
	return input, errs
}

func evalW18(input W18Input) CheckResult {
	rawConfig := buildRawConfig("service.Alerter", input.ServiceAlerter, "service.wuauserv", input.ServiceWuauserv, "service.ClipSrv", input.ServiceClipSrv, "service.Browser", input.ServiceBrowser, "service.CryptSvc", input.ServiceCryptSvc, "service.Dhcp", input.ServiceDhcp, "service.TrkWks", input.ServiceTrkWks, "service.TrkSrv", input.ServiceTrkSrv, "service.Dnscache", input.ServiceDnscache, "service.WerSvc", input.ServiceWerSvc, "service.hidserv", input.ServiceHidserv, "service.ImapiService", input.ServiceImapiService, "service.Irmon", input.ServiceIrmon, "service.Messenger", input.ServiceMessenger, "service.mnmsrvc", input.ServiceMnmsrvc, "service.WmdmPmSN", input.ServiceWmdmPmSN, "service.Spooler", input.ServiceSpooler, "service.RemoteRegistry", input.ServiceRemoteRegistry, "service.SimpTcp", input.ServiceSimpTcp, "service.SSDPSRV", input.ServiceSSDPSRV, "service.WZCSVC", input.ServiceWZCSVC, "service.WlanSvc", input.ServiceWlanSvc)
	active := activeWindowsServiceNames(
		"Alerter", input.ServiceAlerter, "wuauserv", input.ServiceWuauserv,
		"ClipSrv", input.ServiceClipSrv, "Browser", input.ServiceBrowser,
		"CryptSvc", input.ServiceCryptSvc, "Dhcp", input.ServiceDhcp,
		"TrkWks", input.ServiceTrkWks, "TrkSrv", input.ServiceTrkSrv,
		"Dnscache", input.ServiceDnscache, "WerSvc", input.ServiceWerSvc,
		"hidserv", input.ServiceHidserv, "ImapiService", input.ServiceImapiService,
		"Irmon", input.ServiceIrmon, "Messenger", input.ServiceMessenger,
		"mnmsrvc", input.ServiceMnmsrvc, "WmdmPmSN", input.ServiceWmdmPmSN,
		"Spooler", input.ServiceSpooler, "RemoteRegistry", input.ServiceRemoteRegistry,
		"SimpTcp", input.ServiceSimpTcp, "SSDPSRV", input.ServiceSSDPSRV,
		"WZCSVC", input.ServiceWZCSVC, "WlanSvc", input.ServiceWlanSvc,
	)
	if len(active) == 0 {
		return goodResult("가이드의 일반적 불필요 서비스 목록이 모두 중지되어 있습니다.", rawConfig)
	}
	return interviewResult("구동 중인 서비스: "+strings.Join(active, ", ")+". 업무 필요성을 확인하고 불필요 시 중지해야 합니다.", rawConfig)
}
