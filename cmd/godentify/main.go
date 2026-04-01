package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/michael-malenkov/godentify"
)

type fileResult struct {
	File       string  `json:"file"`
	IsCode     bool    `json:"is_code"`
	IsStruct   bool    `json:"is_structured"`
	Language   string  `json:"language,omitempty"`
	Confidence float64 `json:"confidence"`
}

const usage = `godentify - content-based code & structured data detection

Usage:
  godentify <file> [file2 ...]    Detect content type of files
  godentify -                     Read from stdin
  godentify --json <file>         Output as JSON

Flags:
  --json    Output results as JSON
  --min N   Minimum bytes to analyze (default: 64)
  -h        Show this help

Examples:
  godentify main.go config.yaml data.csv
  cat mystery_file | godentify -
  find . -type f | xargs godentify --json
`

func main() {
	args := os.Args[1:]
	if len(args) == 0 {
		fmt.Print(usage)
		os.Exit(0)
	}

	jsonOutput := false
	minBytes := 64
	var files []string

	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "-h", "--help":
			fmt.Print(usage)
			os.Exit(0)
		case "--json":
			jsonOutput = true
		case "--min":
			if i+1 < len(args) {
				i++
				fmt.Sscanf(args[i], "%d", &minBytes)
			}
		default:
			files = append(files, args[i])
		}
	}

	if len(files) == 0 {
		fmt.Fprintf(os.Stderr, "error: no files specified\n")
		os.Exit(1)
	}

	var results []fileResult
	exitCode := 0

	for _, file := range files {
		var content []byte
		var err error
		var displayName string

		if file == "-" {
			content, err = io.ReadAll(os.Stdin)
			displayName = "<stdin>"
		} else {
			content, err = os.ReadFile(file)
			displayName = file
		}

		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %s: %v\n", displayName, err)
			exitCode = 1
			continue
		}

		r := godentify.Detect(content, minBytes)

		out := fileResult{
			File:       displayName,
			IsCode:     r.IsCode,
			IsStruct:   r.IsStructured,
			Language:   r.Language,
			Confidence: r.Confidence,
		}
		results = append(results, out)

		if !jsonOutput {
			printHuman(out, len(files) > 1)
		}
	}

	if jsonOutput {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if len(results) == 1 {
			enc.Encode(results[0])
		} else {
			enc.Encode(results)
		}
	}

	os.Exit(exitCode)
}

func printHuman(o fileResult, showFile bool) {
	prefix := ""
	if showFile {
		prefix = o.File + ": "
	}

	var parts []string

	switch {
	case o.IsCode:
		lang := o.Language
		if lang == "" {
			lang = "unknown"
		}
		parts = append(parts, fmt.Sprintf("code (%s)", lang))
	case o.IsStruct:
		parts = append(parts, fmt.Sprintf("structured (%s)", o.Language))
	default:
		parts = append(parts, "not code")
	}

	parts = append(parts, fmt.Sprintf("%.0f%% confidence", o.Confidence*100))

	// color fileResult if terminal
	line := prefix + strings.Join(parts, ", ")
	if isTerminal() {
		switch {
		case o.IsCode:
			line = "\033[32m" + line + "\033[0m" // green
		case o.IsStruct:
			line = "\033[36m" + line + "\033[0m" // cyan
		default:
			line = "\033[33m" + line + "\033[0m" // yellow
		}
	}

	// show file extension vs detected language mismatch
	if o.IsCode && o.Language != "" {
		ext := strings.TrimPrefix(filepath.Ext(o.File), ".")
		if ext != "" && !matchesExtension(o.Language, ext) {
			if isTerminal() {
				line += " \033[31m[extension mismatch: ." + ext + "]\033[0m"
			} else {
				line += " [extension mismatch: ." + ext + "]"
			}
		}
	}

	fmt.Println(line)
}

var extMap = map[string][]string{
	"go":          {"go"},
	"python":      {"py", "pyw", "pyi"},
	"rust":        {"rs"},
	"javascript":  {"js", "mjs", "cjs", "jsx"},
	"typescript":  {"ts", "tsx", "mts"},
	"cpp":         {"cpp", "cc", "cxx", "hpp", "h"},
	"c":           {"c", "h"},
	"java":        {"java"},
	"csharp":      {"cs"},
	"shell":       {"sh", "bash", "zsh"},
	"sql":         {"sql"},
	"html":        {"html", "htm"},
	"xml":         {"xml", "xsl", "xsd", "wsdl"},
	"xml/pom":     {"xml", "pom"},
	"xml/android": {"xml"},
	"svg":         {"svg"},
	"css":         {"css"},
	"ruby":        {"rb"},
	"php":         {"php"},
	"swift":       {"swift"},
	"kotlin":      {"kt", "kts"},
	"lua":         {"lua"},
	"r":           {"r", "R"},
	"hcl":         {"hcl", "tf"},
	"perl":        {"pl", "pm"},
}

func matchesExtension(lang, ext string) bool {
	exts, ok := extMap[lang]
	if !ok {
		return true // unknown language — can't judge
	}
	ext = strings.ToLower(ext)
	for _, e := range exts {
		if e == ext {
			return true
		}
	}
	return false
}

func isTerminal() bool {
	fi, err := os.Stdout.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}
