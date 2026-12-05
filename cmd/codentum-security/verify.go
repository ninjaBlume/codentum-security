package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/codentum/codentum-security/internal/testevidence"
)

func verifyTestsCmd(args []string) error {
	fs := flag.NewFlagSet("verify-tests", flag.ContinueOnError)
	input := fs.String("input", "", "local test results file")
	inputFormat := fs.String("input-format", "junit", "junit or go-json")
	format := fs.String("format", "markdown", "markdown or json")
	output := fs.String("output", "", "new report path; default stdout")
	var required []string
	fs.Func("expect", "required GROUP::TEST identifier; repeat for each test", func(value string) error {
		required = append(required, value)
		return nil
	})
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *input == "" {
		return errors.New("--input is required")
	}
	if *format != "markdown" && *format != "json" {
		return errors.New("format must be markdown or json")
	}
	data, err := readFile(*input, 8<<20)
	if err != nil {
		return errors.New("could not read test results; expected a regular file of at most 8 MiB")
	}
	data = bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf})
	report, err := testevidence.Verify(bytes.NewReader(data), *inputFormat, required)
	if err != nil {
		return err
	}
	if err := writeOutput(*output, func(w io.Writer) error {
		if *format == "json" {
			enc := json.NewEncoder(w)
			enc.SetIndent("", "  ")
			return enc.Encode(report)
		}
		var result bytes.Buffer
		fmt.Fprintf(&result, "# Required security test results\n\nPass: **%t**\n\n| Required test | Recorded result |\n| --- | --- |\n", report.Passed)
		for _, test := range report.Tests {
			fmt.Fprintf(&result, "| `%s` | %s |\n", test.Case, test.Status)
		}
		_, err := result.WriteTo(w)
		return err
	}); err != nil {
		return err
	}
	if !report.Passed {
		return errors.New("required security tests did not pass verification")
	}
	return nil
}
