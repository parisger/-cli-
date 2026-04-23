package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"sort"
	"strings"
	"time"

	"mdnsmap/internal/dataset"
	"mdnsmap/internal/mdnsdiscover"
	"mdnsmap/internal/netiface"
	"mdnsmap/internal/outputfmt"
	"mdnsmap/internal/portrange"
)

func main() {
	if len(os.Args) < 2 {
		usage(os.Stderr)
		os.Exit(2)
	}

	switch os.Args[1] {
	case "scan":
		if err := runScan(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
	case "replay":
		if err := runReplay(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
	case "-h", "--help", "help":
		usage(os.Stdout)
	default:
		fmt.Fprintln(os.Stderr, "unknown command:", os.Args[1])
		usage(os.Stderr)
		os.Exit(2)
	}
}

func usage(w io.Writer) {
	fmt.Fprintln(w, strings.TrimSpace(`
mdnsmap - mDNS/DNS-SD 资产测绘工具

Usage:
  mdnsmap scan   -cidr <CIDR> -ports <min-max> [-timeout 8s] [-dataset out.jsonl]
  mdnsmap replay -dataset <file.jsonl> -cidr <CIDR> -ports <min-max>
`))
}

func runScan(args []string) error {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var (
		cidrStr   = fs.String("cidr", "", "target CIDR, e.g. 192.168.1.0/24")
		portsStr  = fs.String("ports", "1-65535", "port range, e.g. 1-65535")
		timeout   = fs.Duration("timeout", 8*time.Second, "browse timeout, e.g. 8s")
		datasetFN = fs.String("dataset", "", "optional jsonl dataset output file")
		ifaceName = fs.String("iface", "", "bind to local interface name, e.g. \"WLAN\"")
		localIP   = fs.String("local-ip", "", "bind to local interface by IP, e.g. 192.168.0.149")
	)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *cidrStr == "" {
		return errors.New("missing -cidr")
	}

	prefix, err := netip.ParsePrefix(*cidrStr)
	if err != nil {
		return fmt.Errorf("invalid -cidr: %w", err)
	}
	pr, err := portrange.Parse(*portsStr)
	if err != nil {
		return fmt.Errorf("invalid -ports: %w", err)
	}

	var datasetW *dataset.JSONLWriter
	if *datasetFN != "" {
		f, err := os.Create(*datasetFN)
		if err != nil {
			return err
		}
		defer f.Close()
		datasetW = dataset.NewJSONLWriter(f)
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	ifaces, err := netiface.Resolve(*ifaceName, *localIP)
	if err != nil {
		return err
	}
	var opts []mdnsdiscover.Option
	if len(ifaces) > 0 {
		opts = append(opts, mdnsdiscover.WithIfaces(ifaces))
	}
	collector := mdnsdiscover.NewCollector(prefix, pr, opts...)
	if datasetW != nil {
		collector.OnObservation = func(obs mdnsdiscover.Observation) {
			_ = datasetW.Write(obs)
		}
	}

	if err := collector.Run(ctx); err != nil {
		return err
	}

	report := collector.Report()
	outputfmt.PrintReport(os.Stdout, report)
	return nil
}

func runReplay(args []string) error {
	fs := flag.NewFlagSet("replay", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var (
		datasetFN = fs.String("dataset", "", "jsonl dataset file")
		cidrStr   = fs.String("cidr", "", "target CIDR, e.g. 192.168.1.0/24")
		portsStr  = fs.String("ports", "1-65535", "port range, e.g. 1-65535")
	)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *datasetFN == "" {
		return errors.New("missing -dataset")
	}
	if *cidrStr == "" {
		return errors.New("missing -cidr")
	}

	prefix, err := netip.ParsePrefix(*cidrStr)
	if err != nil {
		return fmt.Errorf("invalid -cidr: %w", err)
	}
	pr, err := portrange.Parse(*portsStr)
	if err != nil {
		return fmt.Errorf("invalid -ports: %w", err)
	}

	f, err := os.Open(*datasetFN)
	if err != nil {
		return err
	}
	defer f.Close()

	dec := json.NewDecoder(f)
	var all []mdnsdiscover.Observation
	for {
		var obs mdnsdiscover.Observation
		if err := dec.Decode(&obs); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return fmt.Errorf("decode dataset: %w", err)
		}
		all = append(all, obs)
	}

	collector := mdnsdiscover.NewCollector(prefix, pr)
	for _, obs := range all {
		collector.Ingest(obs)
	}
	report := collector.Report()

	// Make output deterministic for dataset validation.
	sort.Slice(report.AnswersPTR, func(i, j int) bool { return report.AnswersPTR[i] < report.AnswersPTR[j] })

	outputfmt.PrintReport(os.Stdout, report)
	return nil
}

