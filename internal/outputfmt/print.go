package outputfmt

import (
	"fmt"
	"io"
	"strings"

	"mdnsmap/internal/mdnsdiscover"
)

func PrintReport(w io.Writer, r mdnsdiscover.Report) {
	fmt.Fprintln(w, "services:")
	for _, s := range r.Services {
		fmt.Fprintf(w, "%d/%s %s:\n", s.Port, s.Proto, s.ServiceName)
		if s.Name != "" {
			fmt.Fprintf(w, "Name=%s\n", s.Name)
		}
		if len(s.IPv4) > 0 {
			fmt.Fprintf(w, "IPv4=%s\n", strings.Join(s.IPv4, ","))
		}
		if len(s.IPv6) > 0 {
			fmt.Fprintf(w, "IPv6=%s\n", strings.Join(s.IPv6, ","))
		}
		if s.Hostname != "" {
			fmt.Fprintf(w, "Hostname=%s\n", s.Hostname)
		}
		if s.TTL > 0 {
			fmt.Fprintf(w, "TTL=%d\n", s.TTL)
		}
		for _, b := range s.Banner {
			// Keep original "key=value" richness, align with sample depth.
			fmt.Fprintln(w, b)
		}
	}

	fmt.Fprintln(w, "answers:")
	fmt.Fprintln(w, "PTR:")
	for _, p := range r.AnswersPTR {
		fmt.Fprintln(w, p)
	}
}

