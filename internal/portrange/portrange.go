package portrange

import (
	"fmt"
	"strconv"
	"strings"
)

type Range struct {
	Min uint16
	Max uint16
}

func Parse(s string) (Range, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return Range{}, fmt.Errorf("empty")
	}
	parts := strings.Split(s, "-")
	if len(parts) != 2 {
		return Range{}, fmt.Errorf("expected min-max, got %q", s)
	}
	min64, err := strconv.ParseUint(strings.TrimSpace(parts[0]), 10, 16)
	if err != nil {
		return Range{}, fmt.Errorf("min: %w", err)
	}
	max64, err := strconv.ParseUint(strings.TrimSpace(parts[1]), 10, 16)
	if err != nil {
		return Range{}, fmt.Errorf("max: %w", err)
	}
	r := Range{Min: uint16(min64), Max: uint16(max64)}
	if r.Min == 0 || r.Max == 0 {
		return Range{}, fmt.Errorf("port must be 1..65535")
	}
	if r.Min > r.Max {
		return Range{}, fmt.Errorf("min > max")
	}
	return r, nil
}

func (r Range) Contains(port int) bool {
	if port < 0 || port > 65535 {
		return false
	}
	p := uint16(port)
	return p >= r.Min && p <= r.Max
}

