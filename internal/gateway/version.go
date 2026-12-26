package gateway

import "strings"

var (
	BuildVersion = "dev"
	BuildCommit  = ""
	BuildDate    = ""
)

func VersionString() string {
	v := strings.TrimSpace(BuildVersion)
	if v == "" {
		v = "dev"
	}
	c := strings.TrimSpace(BuildCommit)
	if c != "" {
		return v + " (" + c + ")"
	}
	return v
}

func VersionInfo() map[string]string {
	v := strings.TrimSpace(BuildVersion)
	if v == "" {
		v = "dev"
	}
	info := map[string]string{"version": v}
	if c := strings.TrimSpace(BuildCommit); c != "" {
		info["commit"] = c
	}
	if d := strings.TrimSpace(BuildDate); d != "" {
		info["date"] = d
	}
	return info
}
