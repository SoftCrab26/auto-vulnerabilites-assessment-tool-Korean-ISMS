package main

type Status int

const (
	StatusGood Status = iota
	StatusVulnerable
	StatusInterview
	StatusManual
	StatusNotApplicable
	StatusError
)

// CheckResult is the canonical JSON array element written by aix-check.
// Field order and names match frontend/ui/test_data/*.json (and Ubuntu/DSM scanners).
type CheckResult struct {
	RawConfig        string `json:"RawConfig"`
	VulnerableConfig string `json:"VulnerableConfig"`
	ErrMsg           string `json:"ErrMsg"`
	Description      string `json:"Description"`
	Status           Status `json:"Status"`
	ProcessedConfig  string `json:"ProcessedConfig"`
	Code             string `json:"Code"`
}

func (status Status) toString() string {
	switch status {
	case StatusGood:
		return "Good"
	case StatusVulnerable:
		return "Vulnerable"
	case StatusInterview:
		return "Interview"
	case StatusManual:
		return "Manual"
	case StatusNotApplicable:
		return "Not Applicable"
	case StatusError:
		return "Error"
	default:
		return "Unknown"
	}
}
