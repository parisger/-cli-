package mdnsdiscover

import (
	"net/netip"
	"time"
)

type Observation struct {
	ObservedAt time.Time `json:"observedAt"`

	// Service is DNS-SD type like "_http._tcp".
	Service string `json:"service"`
	Domain  string `json:"domain"`

	Instance string `json:"instance"`
	Hostname string `json:"hostname"`

	Port int `json:"port"`
	TTL  int `json:"ttl,omitempty"`

	IPv4 []netip.Addr `json:"ipv4,omitempty"`
	IPv6 []netip.Addr `json:"ipv6,omitempty"`

	Text []string `json:"text,omitempty"`
}

type ServiceAsset struct {
	Port        int
	Proto       string // "tcp" or "udp"
	ServiceName string // "http", "smb", "workstation"...

	Name     string
	Hostname string
	TTL      int

	IPv4 []string
	IPv6 []string

	// TXT records, kept as raw "k=v" strings to preserve richness.
	Banner []string
}

type Report struct {
	Services   []ServiceAsset
	AnswersPTR []string
}

