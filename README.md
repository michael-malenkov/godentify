# godentify

Content-based code and structured data detection for Go. No file extensions. No metadata. Just bytes in, verdict out.

## Why

Every existing tool (GitHub Linguist, go-enry) answers "what language is this file?" by looking at the filename first. Strip the extension and they're blind.

**godentify** answers a different question: **"is this code?"** — by analyzing the content itself. It also identifies the language when possible and detects structured data formats (JSON, YAML, TOML, CSV, etc.).

Built for security pipelines where filenames can't be trusted — ransomware renames or encrypts them — but useful anywhere you need content-based classification: paste bins, upload filters, data loss prevention, code review tools.

## Install

```bash
go get github.com/michael-malenkov/godentify
```

CLI tool:

```bash
go install github.com/michael-malenkov/godentify/cmd/godentify@latest
```

## Usage

### Library

```go
package main

import (
    "fmt"
    "os"

    "github.com/michael-malenkov/godentify"
)

func main() {
    content, _ := os.ReadFile("mystery_file")
    r := godentify.Detect(content, 64)

    switch {
    case r.IsCode:
        fmt.Printf("Code detected: %s (%.0f%% confidence)\n", r.Language, r.Confidence*100)
    case r.IsStructured:
        fmt.Printf("Structured data: %s (%.0f%% confidence)\n", r.Language, r.Confidence*100)
    default:
        fmt.Println("Not code, not structured data")
        // hand off to your text detection / entropy analysis / etc.
    }
}
```

### CLI

```bash
# Single file
godentify mystery_file

# Multiple files
godentify *.txt

# Pipe from stdin
cat unknown_blob | godentify -

# JSON output
godentify --json suspicious_file

# Scan a directory
find /data -type f | xargs godentify --json
```

Output:

```
main.py: code (python), 83% confidence
config.yaml: structured (yaml), 90% confidence
readme.txt: not code, 36% confidence
bundle.min.js: code (javascript), 80% confidence
data.csv: structured (csv), 90% confidence
mystery.xyz: not code, 0% confidence
```

The CLI highlights extension mismatches — when detected language doesn't match the file extension:

```
sketch.txt: code (python), 83% confidence [extension mismatch: .txt]
```

## Detection results

### Programming languages

| Input | Language | Confidence |
|-------|----------|-----------|
| Go | `go` | 73% |
| Python | `python` | 83% |
| Python (shebang) | `python` | 88% |
| Rust | `rust` | 83% |
| JavaScript | `javascript` | 83% |
| TypeScript | `typescript` | 80% |
| C++ | `cpp` | 88% |
| C | `c` | 83% |
| Java | `java` | 78% |
| Shell/Bash | `shell` | 72% |
| SQL | `sql` | 70% |

### Markup

| Input | Language | Confidence |
|-------|----------|-----------|
| HTML | `html` | 70% |
| XML (Maven POM) | `xml/pom` | 75% |
| SVG | `svg` | 80% |
| CSS | `css` | 70% |

### Minified code

| Input | Language | Confidence |
|-------|----------|-----------|
| Minified JS | `javascript` | 80% |
| Minified CSS | `css` | 83% |
| Minified HTML | `html` | 85% |

### Structured data

| Input | Format | Confidence |
|-------|--------|-----------|
| JSON (any size) | `json` | 95% |
| JSON array | `json` | 95% |
| NDJSON | `json` | 95% |
| YAML | `yaml` | 90% |
| YAML (no `---`) | `yaml` | 80% |
| TOML | `toml` | 90% |
| CSV | `csv` | 90% |
| TSV | `tsv` | 90% |
| .env | `env` | 90% |
| INI | `ini` | 75% |

### Negative cases (correctly rejected)

| Input | IsCode | IsStructured | Confidence |
|-------|--------|-------------|-----------|
| English prose | false | false | 36% |
| Random bytes | false | false | 30% |
| Encrypted data (entropy 7.8) | false | false | 40% |
| Tiny input (<64B) | false | false | 0% |

## How it works

No ML. No training data. Pure deterministic heuristics.

### Code detection (9 signals)

1. **Special character ratio** — `{}();=<>` density. Code: 0.08–0.25. Prose: <0.05.
2. **Keyword density** — two-tier system: strong keywords (`func`, `return`, `class`) always count; weak keywords (`and`, `or`, `in`) only count when strong ones are present. Prevents false positives on English prose.
3. **Indent consistency** — code has structured, repeating indent levels at regular multiples.
4. **Line length coefficient of variation** — code has a characteristic stddev/mean ratio.
5. **Shannon entropy** — code: 4.2–5.6. Encrypted: 7.5+.
6. **Line entropy sawtooth** — code alternates between low-entropy lines (braces, blanks) and high-entropy lines. Sign changes in per-line entropy deltas produce a sawtooth pattern.
7. **Bracket balance** — balanced `{}()[]` pairs with sufficient density.
8. **Comment patterns** — `//`, `#`, `/* */`, `<!-- -->`, etc.
9. **Markup signal** — HTML/XML tags, attributes, DOCTYPE, CSS selectors.

### Minified code path

Files with <3 lines but ≥200 bytes trigger a separate scoring path. Line-based metrics (indent, sawtooth, line stddev) are skipped. Character-level signals (spec char ratio, bracket balance, keyword density per 80-char window) get higher weights to compensate.

### Structured data detection

Runs before code detection with no minimum size requirement. Pattern-based detection for JSON (`"key":` after `{`/`[`), YAML (`key: value` lines, `---` marker), TOML (dotted `[section.name]` headers), CSV/TSV (consistent delimiter counts), .env (`UPPER_CASE=value`), and INI (`[section]` headers).

A fast pre-check for strong code markers (`package`, `import`, `#include`, `func`, `def`, etc.) prevents false positives on code files that embed structured data as test fixtures.

### Language identification

Three-stage identification when `IsCode` is true:

1. **Shebang** — `#!/usr/bin/env python` → instant identification.
2. **Markup patterns** — DOCTYPE, `<html>`, `<svg>`, `<?xml>` → HTML/XML/SVG.
3. **Token fingerprinting** — language-specific token sets with minimum hit thresholds. Includes disambiguation for C/C++, Java/C#, and JavaScript/TypeScript.

## Comparison with go-enry

| | godentify | go-enry |
|---|---|---|
| Detection method | Content analysis | Extension → heuristics → content fallback |
| Without file extension | Full capability | Severely degraded |
| Minified files | Dedicated scoring path | No support |
| Structured data | JSON, YAML, TOML, CSV, TSV, .env, INI | Not a goal |
| Languages | ~17 + markup | 600+ |
| Binary "is this code?" answer | Primary output | Not available |
| Encrypted/corrupted detection | Rejects (low confidence) | Silent failure |
| Dependencies | Zero | Zero |
| Use case | Security, content classification | Repository language stats |

go-enry is excellent for what GitHub Linguist does — identifying languages in repositories where filenames are trustworthy. godentify solves a different problem: content classification when you can't trust anything except the bytes.

## Performance

```
BenchmarkDetect-2    10000    ~108µs/op    7.7KB/op    122 allocs/op
```

Measured on a ~300 byte Go snippet. Sufficient for real-time file monitoring on write operations.

## Limitations

- **Polyglot files** — code containing embedded literals of another language (test files with JSON/YAML fixtures, Go files with CSS regex patterns) may get the wrong language identification. `IsCode` is still correct; `Language` may point to the embedded format.
- **Language coverage** — identifies ~17 languages vs go-enry's 600+. Unknown languages still get `IsCode: true` with `Language: "unknown"` as long as structural signals are present.
- **Small files** — code detection requires ≥3 non-empty lines (or ≥200 bytes for minified path). Structured data detection has no minimum size.
- **Prose in non-Latin scripts** — the prose rejection heuristics are tuned for ASCII/Latin content. Non-Latin prose may occasionally score higher on code signals.

## API

```go
// Detect analyzes raw content and classifies it.
// minBytes: minimum content size to analyze (recommend 64).
func Detect(content []byte, minBytes int) Result

type Result struct {
    IsCode       bool    // true if content is source code or markup
    IsStructured bool    // true if content is JSON/YAML/TOML/CSV/etc.
    Language     string  // identified language or format
    Confidence   float64 // 0.0–1.0
    Scores       Scores  // signal breakdown for debugging
}
```

`IsCode` and `IsStructured` are mutually exclusive. If both are false, the content is either natural language text, binary data, or encrypted — hand off to your own pipeline.

## License

MIT
