package godentify

import (
	"math"
	"regexp"
	"strings"
	"unicode"
)

// Result holds the detection verdict.
type Result struct {
	IsCode       bool    `json:"is_code"`
	IsStructured bool    `json:"is_structured"` // JSON, YAML, TOML, CSV, INI, .env
	Language     string  `json:"language"`      // "go", "python", "html", "json", "yaml", etc.
	Confidence   float64 `json:"confidence"`    // 0.0 - 1.0
	Scores       Scores  `json:"scores"`
}

// Scores breaks down individual signal contributions.
type Scores struct {
	SpecCharRatio  float64 `json:"spec_char_ratio"`
	KeywordDensity float64 `json:"keyword_density"`
	IndentConsist  float64 `json:"indent_consistency"`
	LineLenStdDev  float64 `json:"line_len_stddev"`
	Entropy        float64 `json:"entropy"`
	LineEntropySaw float64 `json:"line_entropy_saw"`
	BracketBalance float64 `json:"bracket_balance"`
	CommentSignal  float64 `json:"comment_signal"`
	MarkupSignal   float64 `json:"markup_signal"`
}

// --- Language fingerprints ---

// langFingerprint defines unique tokens per language.
// Tokens are ordered by specificity — first match with enough hits wins.
type langFingerprint struct {
	Name   string
	Tokens []string
	Min    int // minimum token hits to claim this language
}

var langFingerprints = []langFingerprint{
	{"go", []string{"func ", "package ", "go ", "defer ", "chan ", ":= ", "fmt.", "range ", "goroutine"}, 2},
	{"rust", []string{"fn ", "let mut ", "impl ", "pub fn", "use std::", "-> ", "unwrap()", "&self", "crate", "mod "}, 2},
	{"python", []string{"def ", "import ", "elif ", "except ", "self.", "print(", "__init__", "lambda ", "yield ", "async def"}, 2},
	{"javascript", []string{"const ", "let ", "=> ", "require(", "async ", "console.", "document.", "===", "!==", "Promise"}, 2},
	{"typescript", []string{"interface ", ": string", ": number", ": boolean", "<T>", "readonly ", "as ", "keyof ", "enum "}, 2},
	{"java", []string{"public class", "private ", "System.out", "void ", "throws ", "@Override", "extends ", "implements "}, 2},
	{"csharp", []string{"using System", "namespace ", "public class", "async Task", "var ", "=> ", "string ", "Console."}, 2},
	{"cpp", []string{"#include", "std::", "cout", "cin", "endl", "nullptr", "template<", "virtual ", "::iterator"}, 2},
	{"c", []string{"#include", "printf(", "malloc(", "free(", "sizeof(", "NULL", "void ", "int main"}, 2},
	{"ruby", []string{"def ", "end\n", "puts ", "require ", "class ", "attr_", "do |", ".each ", "nil", "@"}, 3},
	{"php", []string{"<?php", "$", "->", "echo ", "function ", "array(", "require_once", "namespace "}, 2},
	{"shell", []string{"#!/bin/", "echo ", "fi\n", "done\n", "then\n", "elif ", "esac", "-eq ", "$("}, 2},
	{"sql", []string{"SELECT ", "FROM ", "WHERE ", "INSERT ", "UPDATE ", "DELETE ", "JOIN ", "CREATE TABLE", "ALTER "}, 2},
	{"swift", []string{"func ", "var ", "let ", "guard ", "import Foundation", "struct ", "protocol ", "extension "}, 3},
	{"kotlin", []string{"fun ", "val ", "var ", "when ", "companion object", "data class", "suspend ", "coroutine"}, 2},
	{"lua", []string{"local ", "function ", "then\n", "end\n", "require(", "nil", "elseif ", "pairs("}, 2},
	{"r", []string{"<- ", "function(", "library(", "data.frame", "ggplot", "c(", "print(", "summary("}, 2},
	{"hcl", []string{"resource ", "variable ", "provider ", "module ", "output ", "terraform ", "data "}, 2},
}

// shebangs maps shebang prefixes to language names.
var shebangs = map[string]string{
	"#!/usr/bin/env python":  "python",
	"#!/usr/bin/python":      "python",
	"#!/usr/bin/env node":    "javascript",
	"#!/usr/bin/env ruby":    "ruby",
	"#!/usr/bin/ruby":        "ruby",
	"#!/usr/bin/env perl":    "perl",
	"#!/usr/bin/perl":        "perl",
	"#!/bin/bash":            "shell",
	"#!/bin/sh":              "shell",
	"#!/usr/bin/env bash":    "shell",
	"#!/usr/bin/env zsh":     "shell",
	"#!/usr/bin/env lua":     "lua",
	"#!/usr/bin/env Rscript": "r",
}

// code-specific special characters
var specChars = map[rune]bool{
	'{': true, '}': true, '(': true, ')': true,
	';': true, '=': true, '<': true, '>': true,
	'[': true, ']': true, '&': true, '|': true,
	'!': true, '+': true, '-': true, '*': true,
	'/': true, '%': true, '^': true, '~': true,
	':': true,
}

// strongKeywords — unambiguous, rarely appear in normal prose
var strongKeywords = map[string]bool{
	"if": true, "else": true, "for": true, "while": true,
	"switch": true, "case": true, "break": true, "continue": true,
	"return": true, "goto": true, "try": true, "catch": true,
	"throw": true, "finally": true, "yield": true, "await": true,
	"func": true, "function": true, "def": true, "fn": true,
	"class": true, "struct": true, "interface": true, "enum": true,
	"trait": true, "impl": true, "abstract": true,
	"var": true, "let": true, "const": true, "static": true,
	"mut": true, "pub": true, "private": true, "public": true,
	"protected": true, "override": true, "virtual": true,
	"import": true, "package": true, "require": true,
	"export": true, "namespace": true,
	"int": true, "bool": true, "float": true,
	"double": true, "void": true, "byte": true, "char": true,
	"nil": true, "null": true, "undefined": true,
	"None": true, "self": true, "this": true,
	"chan": true, "defer": true, "select": true,
	"range": true, "append": true,
	"crate": true, "unsafe": true,
	"elif": true, "except": true, "raise": true,
	"lambda": true, "println": true, "printf": true, "fprintf": true,
	// sql
	"SELECT": true, "FROM": true, "WHERE": true, "INSERT": true,
	"UPDATE": true, "DELETE": true, "CREATE": true, "ALTER": true,
	"DROP": true, "JOIN": true, "LEFT": true, "RIGHT": true, "INNER": true,
	"GROUP": true, "ORDER": true, "HAVING": true, "LIMIT": true,
	"INTO": true, "VALUES": true, "SET": true, "TABLE": true,
	"INDEX": true, "PRIMARY": true, "FOREIGN": true, "REFERENCES": true,
	"BEGIN": true, "COMMIT": true, "ROLLBACK": true, "TRANSACTION": true,
}

// weakKeywords — appear in code but also in English prose
var weakKeywords = map[string]bool{
	"type": true, "module": true, "from": true, "include": true,
	"using": true, "string": true, "true": true, "false": true,
	"go": true, "map": true, "make": true,
	"match": true, "loop": true, "move": true, "ref": true,
	"where": true, "mod": true, "pass": true,
	"with": true, "as": true, "in": true,
	"is": true, "not": true, "and": true, "or": true,
}

var commentPrefixes = []string{
	"//", "#", "/*", "*/", "<!--", "-->",
	"--", "/**", "///", "##", "\"\"\"", "'''",
}

// --- Markup detection patterns (compiled once) ---
var (
	reOpenTag   = regexp.MustCompile(`<[a-zA-Z][a-zA-Z0-9]*[\s/>]`)
	reCloseTag  = regexp.MustCompile(`</[a-zA-Z][a-zA-Z0-9]*\s*>`)
	reSelfClose = regexp.MustCompile(`/>`)
	reAttribute = regexp.MustCompile(`[a-zA-Z][\w-]*\s*=\s*["']`)
	reDoctype   = regexp.MustCompile(`(?i)<!DOCTYPE\s`)
	reXMLDecl   = regexp.MustCompile(`<\?xml\s`)
	reCSSBlock  = regexp.MustCompile(`[.#@][a-zA-Z][\w-]*\s*\{`)
	reCSSProp   = regexp.MustCompile(`\b[\w-]+\s*:\s*[^;]+;`)
)

// Detect analyzes raw content and returns whether it looks like code
// or structured data. minBytes is the minimum content size (recommend 64).
func Detect(content []byte, minBytes int) Result {
	if len(content) < minBytes {
		return Result{}
	}

	text := string(content)
	lines := strings.Split(text, "\n")

	var nonEmpty []string
	for _, l := range lines {
		if strings.TrimSpace(l) != "" {
			nonEmpty = append(nonEmpty, l)
		}
	}
	if len(nonEmpty) == 0 {
		return Result{}
	}

	// Fast code pre-check: if the file starts with unambiguous code markers,
	// skip structured detection entirely. Prevents false positives on code
	// files that embed structured data (test files, config templates, etc.)
	likelyCode := hasStrongCodeMarkers(nonEmpty)

	// Structured data check — works on any size,
	// catches the gap where lingua can't tokenize and code detector
	// rejects small files. Only runs when no strong code markers found.
	if !likelyCode {
		if format, conf := detectStructured(text, nonEmpty); conf >= 0.6 {
			return Result{
				IsStructured: true,
				Language:     format,
				Confidence:   conf,
			}
		}
	}

	// Code detection needs enough content
	isMinified := len(nonEmpty) < 3 && len(content) >= 200
	if len(nonEmpty) < 3 && !isMinified {
		return Result{}
	}

	var scores Scores
	var confidence float64

	if isMinified {
		scores = calcMinifiedScores(text, content, nonEmpty)
		confidence = computeMinifiedConfidence(scores)
	} else {
		scores = Scores{
			SpecCharRatio:  calcSpecCharRatio(text),
			KeywordDensity: calcKeywordDensity(nonEmpty),
			IndentConsist:  calcIndentConsistency(lines),
			LineLenStdDev:  calcLineLenStdDev(nonEmpty),
			Entropy:        shannonEntropy(content),
			LineEntropySaw: calcLineEntropySawtooth(lines),
			BracketBalance: calcBracketBalance(text),
			CommentSignal:  calcCommentSignal(nonEmpty),
			MarkupSignal:   calcMarkupSignal(text, nonEmpty),
		}
		confidence = computeCodeConfidence(scores)
	}

	isCode := confidence >= 0.55
	lang := ""
	if isCode {
		lang = identifyLanguage(text, nonEmpty, scores)
	}

	return Result{
		IsCode:     isCode,
		Language:   lang,
		Confidence: confidence,
		Scores:     scores,
	}
}

// --- Language identification ---

// identifyLanguage determines the most likely language from content.
func identifyLanguage(text string, nonEmpty []string, scores Scores) string {
	// 1. Shebang — instant identification
	if len(nonEmpty) > 0 {
		firstLine := strings.TrimSpace(nonEmpty[0])
		for prefix, lang := range shebangs {
			if strings.HasPrefix(firstLine, prefix) {
				return lang
			}
		}
	}

	// 2. Markup — check before programming languages
	if scores.MarkupSignal >= 0.4 {
		return identifyMarkupType(text)
	}

	// 3. Language fingerprinting by token matching (before CSS — CSS patterns
	// appear as string literals in code that manipulates CSS)
	bestLang := ""
	bestHits := 0

	for _, fp := range langFingerprints {
		hits := 0
		for _, token := range fp.Tokens {
			if strings.Contains(text, token) {
				hits++
			}
		}
		if hits >= fp.Min && hits > bestHits {
			bestHits = hits
			bestLang = fp.Name
		}
	}

	// C vs C++ disambiguation
	if bestLang == "c" {
		for _, cppToken := range []string{"class ", "cout", "cin", "std::", "template<", "namespace "} {
			if strings.Contains(text, cppToken) {
				bestLang = "cpp"
				break
			}
		}
	}

	// Java vs C# disambiguation
	if bestLang == "java" && strings.Contains(text, "using System") {
		bestLang = "csharp"
	}

	// JS vs TS disambiguation
	if bestLang == "javascript" {
		for _, tsToken := range []string{": string", ": number", ": boolean", "interface ", "<T>"} {
			if strings.Contains(text, tsToken) {
				bestLang = "typescript"
				break
			}
		}
	}

	if bestLang != "" {
		return bestLang
	}

	// 4. CSS fallback — only if no programming language matched
	cssBlocks := len(reCSSBlock.FindAllString(text, -1))
	cssProps := len(reCSSProp.FindAllString(text, -1))
	if cssBlocks >= 2 && cssProps >= 4 {
		return "css"
	}

	return "unknown"
}

// identifyMarkupType distinguishes between HTML, XML, SVG, etc.
func identifyMarkupType(text string) string {
	lower := strings.ToLower(text)

	// SVG
	if strings.Contains(lower, "<svg") {
		return "svg"
	}

	// HTML
	if reDoctype.MatchString(text) || strings.Contains(lower, "<html") ||
		strings.Contains(lower, "<body") || strings.Contains(lower, "<head") ||
		strings.Contains(lower, "<div") || strings.Contains(lower, "<script") {
		return "html"
	}

	// XML declaration
	if reXMLDecl.MatchString(text) {
		// check for specific XML dialects
		if strings.Contains(lower, "maven") || strings.Contains(text, "<project") {
			return "xml/pom"
		}
		if strings.Contains(text, "<manifest") {
			return "xml/android"
		}
		return "xml"
	}

	// Generic XML (has tags but no HTML markers)
	openTags := len(reOpenTag.FindAllString(text, -1))
	closeTags := len(reCloseTag.FindAllString(text, -1))
	if openTags > 2 && closeTags > 2 {
		return "xml"
	}

	return "markup"
}

// --- Strong code markers (fast pre-check) ---

// codeStartMarkers are line prefixes that unambiguously indicate code.
var codeStartMarkers = []string{
	"package ", "import ", "#include", "#!/",
	"func ", "def ", "fn ", "class ",
	"module ", "use ", "using ",
	"from ", "require(",
	"pub fn", "pub struct",
	"public class", "public static",
	"var ", "let ", "const ",
}

// hasStrongCodeMarkers checks the first ~20 non-empty lines for
// unambiguous code indicators. Fast O(lines*markers) scan.
func hasStrongCodeMarkers(nonEmpty []string) bool {
	limit := len(nonEmpty)
	if limit > 20 {
		limit = 20
	}
	for i := 0; i < limit; i++ {
		trimmed := strings.TrimSpace(nonEmpty[i])
		for _, marker := range codeStartMarkers {
			if strings.HasPrefix(trimmed, marker) {
				return true
			}
		}
	}
	return false
}

// --- Structured data detection ---
// Fast checks that work even on small/single-line content.
// Catches the gap where lingua can't tokenize structured formats.

var (
	reJSONKeyVal = regexp.MustCompile(`"[^"]*"\s*:`)
	reYAMLKeyVal = regexp.MustCompile(`(?m)^\s*[\w][\w.-]*\s*:\s*\S`)
	reYAMLDash   = regexp.MustCompile(`(?m)^\s*-\s+\S`)
	reTOMLHeader = regexp.MustCompile(`(?m)^\s*\[[\w.-]+\]`)
	reTOMLKeyVal = regexp.MustCompile(`(?m)^\s*[\w.-]+\s*=\s*`)
	reEnvLine    = regexp.MustCompile(`(?m)^[A-Z][A-Z0-9_]*=`)
	reINIHeader  = regexp.MustCompile(`(?m)^\s*\[[^\[\]]+\]\s*$`)
	reINIKeyVal  = regexp.MustCompile(`(?m)^\s*[\w.-]+\s*=\s*`)
)

// detectStructured checks if content is a structured data format.
// Returns (format, confidence) where confidence >= 0.6 means "yes".
func detectStructured(text string, nonEmpty []string) (string, float64) {
	trimmed := strings.TrimSpace(text)
	if len(trimmed) == 0 {
		return "", 0
	}

	// JSON: starts with { or [ and has "key": patterns
	if trimmed[0] == '{' {
		jsonKeys := len(reJSONKeyVal.FindAllString(text, -1))
		if jsonKeys >= 1 {
			conf := math.Min(float64(jsonKeys)*0.15+0.5, 0.95)
			return "json", conf
		}
	}
	// JSON array: starts with [ but NOT [word] (that's TOML/INI section)
	if trimmed[0] == '[' && len(trimmed) > 1 {
		second := trimmed[1]
		// JSON arrays start with [{, [", [0-9, [t, [f, [n, [- — not [letter then word]
		if second == '{' || second == '"' || second == '[' ||
			(second >= '0' && second <= '9') || second == '-' ||
			second == 't' || second == 'f' || second == 'n' {
			jsonKeys := len(reJSONKeyVal.FindAllString(text, -1))
			if jsonKeys >= 1 {
				conf := math.Min(float64(jsonKeys)*0.15+0.5, 0.95)
				return "json", conf
			}
			if strings.Contains(trimmed, ",") && len(trimmed) < 1000 {
				return "json", 0.7
			}
		}
	}

	// YAML: "---" document start or key: value lines with indentation
	if strings.HasPrefix(trimmed, "---") {
		yamlKeys := len(reYAMLKeyVal.FindAllString(text, -1))
		if yamlKeys >= 1 {
			return "yaml", 0.9
		}
		return "yaml", 0.7
	}
	// YAML without ---: key-value lines with indent structure
	if len(nonEmpty) >= 3 {
		yamlKeys := len(reYAMLKeyVal.FindAllString(text, -1))
		yamlDashes := len(reYAMLDash.FindAllString(text, -1))
		yamlRatio := float64(yamlKeys+yamlDashes) / float64(len(nonEmpty))
		if yamlRatio >= 0.6 && yamlKeys >= 3 {
			// check it's not just prose with colons
			if !isLikelyProse(text, nonEmpty) {
				return "yaml", math.Min(yamlRatio, 0.9)
			}
		}
	}

	// TOML vs INI: both use [section] + key = value
	// TOML distinguishers: dotted sections [a.b], inline tables { k = v }, arrays [v1, v2]
	tomlHeaders := len(reTOMLHeader.FindAllString(text, -1))
	tomlKV := len(reTOMLKeyVal.FindAllString(text, -1))
	if tomlHeaders >= 1 && tomlKV >= 2 {
		hasDotHeader := regexp.MustCompile(`(?m)^\s*\[[\w]+\.[\w.]+\]`).MatchString(text)
		hasInlineTable := strings.Contains(text, "= {") || strings.Contains(text, "= [")
		if hasDotHeader || hasInlineTable {
			conf := math.Min(float64(tomlHeaders+tomlKV)/float64(len(nonEmpty))*1.2, 0.9)
			return "toml", math.Max(conf, 0.7)
		}
	}

	// .env: ALL_CAPS_KEY=value lines
	if len(nonEmpty) >= 2 {
		envHits := len(reEnvLine.FindAllString(text, -1))
		envRatio := float64(envHits) / float64(len(nonEmpty))
		if envRatio >= 0.6 && envHits >= 2 {
			return "env", math.Min(envRatio, 0.9)
		}
	}

	// INI: [section] + key=value (no dotted headers = not TOML)
	iniHeaders := len(reINIHeader.FindAllString(text, -1))
	iniKV := len(reINIKeyVal.FindAllString(text, -1))
	if iniHeaders >= 2 && iniKV >= 2 {
		return "ini", 0.75
	}

	// CSV/TSV: consistent delimiter counts across lines
	if len(nonEmpty) >= 3 {
		if format, conf := detectCSV(nonEmpty); conf >= 0.6 {
			return format, conf
		}
	}

	return "", 0
}

// isLikelyProse is a quick check to avoid YAML false positives on prose with colons.
func isLikelyProse(text string, nonEmpty []string) bool {
	// prose has high letter ratio and sentence-ending punctuation
	letters := 0
	sentenceEnd := 0
	total := 0
	for _, r := range text {
		if !unicode.IsSpace(r) {
			total++
		}
		if unicode.IsLetter(r) {
			letters++
		}
		if r == '.' || r == '!' || r == '?' {
			sentenceEnd++
		}
	}
	if total == 0 {
		return false
	}
	letterRatio := float64(letters) / float64(total)
	puncPerLine := float64(sentenceEnd) / float64(len(nonEmpty))
	return letterRatio > 0.80 && puncPerLine > 0.5
}

// detectCSV checks for consistent delimiter counts.
func detectCSV(nonEmpty []string) (string, float64) {
	type delimCheck struct {
		name  string
		delim byte
	}
	checks := []delimCheck{
		{"csv", ','},
		{"tsv", '\t'},
	}

	for _, dc := range checks {
		counts := make([]int, len(nonEmpty))
		for i, line := range nonEmpty {
			for _, b := range []byte(line) {
				if b == dc.delim {
					counts[i]++
				}
			}
		}
		if counts[0] < 2 {
			continue
		}
		ref := counts[0]
		matching := 0
		for _, c := range counts {
			if c == ref {
				matching++
			}
		}
		consistency := float64(matching) / float64(len(counts))
		if consistency >= 0.7 {
			return dc.name, math.Min(consistency, 0.9)
		}
	}
	return "", 0
}

// --- Minified path ---

func calcMinifiedScores(text string, content []byte, nonEmpty []string) Scores {
	return Scores{
		SpecCharRatio:  calcSpecCharRatio(text),
		KeywordDensity: calcKeywordDensityFullText(text),
		Entropy:        shannonEntropy(content),
		BracketBalance: calcBracketBalance(text),
		MarkupSignal:   calcMarkupSignal(text, nonEmpty),
	}
}

func calcKeywordDensityFullText(text string) float64 {
	words := tokenize(text)
	if len(words) == 0 {
		return 0
	}
	strongHits := 0
	weakHits := 0
	seen := make(map[string]bool)
	for _, w := range words {
		if seen[w] {
			if strongKeywords[w] {
				strongHits++
			}
			continue
		}
		seen[w] = true
		if strongKeywords[w] {
			strongHits++
		} else if weakKeywords[w] {
			weakHits++
		}
	}
	total := strongHits
	if strongHits > 0 {
		total += weakHits / 2
	}
	pseudoLines := math.Max(float64(len(text))/80.0, 1.0)
	return float64(total) / pseudoLines
}

func computeMinifiedConfidence(s Scores) float64 {
	score := 0.0

	switch {
	case s.SpecCharRatio >= 0.15:
		score += 0.25
	case s.SpecCharRatio >= 0.10:
		score += 0.20
	case s.SpecCharRatio >= 0.06:
		score += 0.12
	}

	switch {
	case s.KeywordDensity >= 0.5:
		score += 0.25
	case s.KeywordDensity >= 0.3:
		score += 0.18
	case s.KeywordDensity >= 0.15:
		score += 0.12
	case s.KeywordDensity >= 0.05:
		score += 0.06
	}

	if s.Entropy >= 4.0 && s.Entropy <= 6.0 {
		score += 0.10
	}

	switch {
	case s.BracketBalance >= 0.7:
		score += 0.20
	case s.BracketBalance >= 0.4:
		score += 0.10
	}

	switch {
	case s.MarkupSignal >= 0.5:
		score += 0.25
	case s.MarkupSignal >= 0.3:
		score += 0.18
	case s.MarkupSignal >= 0.15:
		score += 0.10
	}

	if score > 1.0 {
		score = 1.0
	}
	return score
}

// --- Signal calculators ---

func calcSpecCharRatio(text string) float64 {
	if len(text) == 0 {
		return 0
	}
	total := 0
	specCount := 0
	for _, r := range text {
		if !unicode.IsSpace(r) {
			total++
			if specChars[r] {
				specCount++
			}
		}
	}
	if total == 0 {
		return 0
	}
	return float64(specCount) / float64(total)
}

func calcKeywordDensity(nonEmpty []string) float64 {
	if len(nonEmpty) == 0 {
		return 0
	}
	strongHits := 0
	weakHits := 0
	for _, line := range nonEmpty {
		words := tokenize(line)
		seen := make(map[string]bool)
		for _, w := range words {
			if seen[w] {
				continue
			}
			seen[w] = true
			if strongKeywords[w] {
				strongHits++
			} else if weakKeywords[w] {
				weakHits++
			}
		}
	}
	total := strongHits
	if strongHits > 0 {
		total += weakHits / 2
	}
	return float64(total) / float64(len(nonEmpty))
}

func tokenize(line string) []string {
	var tokens []string
	var buf strings.Builder
	for _, r := range line {
		if unicode.IsLetter(r) || r == '_' {
			buf.WriteRune(r)
		} else {
			if buf.Len() > 0 {
				tokens = append(tokens, buf.String())
				buf.Reset()
			}
		}
	}
	if buf.Len() > 0 {
		tokens = append(tokens, buf.String())
	}
	return tokens
}

func calcIndentConsistency(lines []string) float64 {
	indentCounts := make(map[int]int)
	total := 0
	for _, line := range lines {
		if strings.TrimSpace(line) == "" {
			continue
		}
		indent := 0
		for _, r := range line {
			if r == ' ' {
				indent++
			} else if r == '\t' {
				indent += 4
			} else {
				break
			}
		}
		indentCounts[indent]++
		total++
	}
	if total == 0 {
		return 0
	}

	indentedLines := 0
	for level, count := range indentCounts {
		if level > 0 {
			indentedLines += count
		}
	}
	indentRatio := float64(indentedLines) / float64(total)

	regularCount := 0
	for level, count := range indentCounts {
		if level == 0 || level%2 == 0 {
			regularCount += count
		}
	}
	regularity := float64(regularCount) / float64(total)

	return indentRatio*0.6 + regularity*0.4
}

func calcLineLenStdDev(nonEmpty []string) float64 {
	if len(nonEmpty) < 2 {
		return 0
	}
	sum := 0.0
	for _, l := range nonEmpty {
		sum += float64(len(l))
	}
	mean := sum / float64(len(nonEmpty))
	if mean == 0 {
		return 0
	}

	variance := 0.0
	for _, l := range nonEmpty {
		diff := float64(len(l)) - mean
		variance += diff * diff
	}
	variance /= float64(len(nonEmpty))
	return math.Sqrt(variance) / mean
}

func shannonEntropy(data []byte) float64 {
	if len(data) == 0 {
		return 0
	}
	freq := make(map[byte]int)
	for _, b := range data {
		freq[b]++
	}
	entropy := 0.0
	l := float64(len(data))
	for _, count := range freq {
		p := float64(count) / l
		if p > 0 {
			entropy -= p * math.Log2(p)
		}
	}
	return entropy
}

func calcLineEntropySawtooth(lines []string) float64 {
	if len(lines) < 5 {
		return 0
	}
	entropies := make([]float64, 0, len(lines))
	for _, line := range lines {
		if len(line) < 2 {
			entropies = append(entropies, 0)
			continue
		}
		entropies = append(entropies, shannonEntropy([]byte(line)))
	}

	signChanges := 0
	prevDelta := 0.0
	for i := 1; i < len(entropies); i++ {
		delta := entropies[i] - entropies[i-1]
		if prevDelta != 0 && delta != 0 {
			if (prevDelta > 0 && delta < 0) || (prevDelta < 0 && delta > 0) {
				signChanges++
			}
		}
		if delta != 0 {
			prevDelta = delta
		}
	}

	maxChanges := len(entropies) - 2
	if maxChanges <= 0 {
		return 0
	}
	return float64(signChanges) / float64(maxChanges)
}

func calcBracketBalance(text string) float64 {
	pairs := map[rune]rune{'{': '}', '(': ')', '[': ']'}
	stacks := make(map[rune]int)
	total := 0
	matched := 0

	for _, r := range text {
		if _, isOpener := pairs[r]; isOpener {
			stacks[r]++
			total++
		}
		for opener, closer := range pairs {
			if r == closer {
				if stacks[opener] > 0 {
					stacks[opener]--
					matched++
				}
				total++
			}
		}
	}

	if total == 0 {
		return 0
	}
	balanceRatio := float64(matched*2) / float64(total)
	densityScore := math.Min(float64(total)/float64(len(text))*100, 1.0)
	return balanceRatio*0.7 + densityScore*0.3
}

func calcCommentSignal(nonEmpty []string) float64 {
	if len(nonEmpty) == 0 {
		return 0
	}
	commentLines := 0
	for _, line := range nonEmpty {
		trimmed := strings.TrimSpace(line)
		for _, prefix := range commentPrefixes {
			if strings.HasPrefix(trimmed, prefix) {
				commentLines++
				break
			}
		}
	}
	ratio := float64(commentLines) / float64(len(nonEmpty))
	if ratio > 0.01 && ratio < 0.5 {
		return 1.0
	}
	if ratio >= 0.5 {
		return 0.3
	}
	return 0
}

func calcMarkupSignal(text string, nonEmpty []string) float64 {
	if len(nonEmpty) == 0 {
		return 0
	}

	signals := 0.0
	maxSignals := 5.0

	openTags := len(reOpenTag.FindAllString(text, -1))
	closeTags := len(reCloseTag.FindAllString(text, -1))
	selfClose := len(reSelfClose.FindAllString(text, -1))

	tagDensity := float64(openTags+closeTags+selfClose) / float64(len(nonEmpty))
	if tagDensity >= 1.0 {
		signals += 1.0
	} else if tagDensity >= 0.3 {
		signals += 0.5
	}

	if openTags > 0 && closeTags > 0 {
		balance := 1.0 - math.Abs(float64(openTags-closeTags-selfClose))/math.Max(float64(openTags), 1)
		if balance > 0.5 {
			signals += 1.0
		} else if balance > 0.2 {
			signals += 0.5
		}
	}

	attrCount := len(reAttribute.FindAllString(text, -1))
	if attrCount > 3 {
		signals += 1.0
	} else if attrCount > 0 {
		signals += 0.5
	}

	if reDoctype.MatchString(text) || reXMLDecl.MatchString(text) {
		signals += 1.0
	}

	cssBlocks := len(reCSSBlock.FindAllString(text, -1))
	cssProps := len(reCSSProp.FindAllString(text, -1))
	if cssBlocks >= 2 && cssProps >= 3 {
		signals += 1.0
	} else if cssBlocks >= 1 || cssProps >= 2 {
		signals += 0.5
	}

	return signals / maxSignals
}

// computeCodeConfidence combines all scores into a code confidence value.
func computeCodeConfidence(s Scores) float64 {
	score := 0.0

	switch {
	case s.SpecCharRatio >= 0.10:
		score += 0.20
	case s.SpecCharRatio >= 0.06:
		score += 0.12
	case s.SpecCharRatio >= 0.03:
		score += 0.05
	}

	switch {
	case s.KeywordDensity >= 0.8:
		score += 0.25
	case s.KeywordDensity >= 0.4:
		score += 0.18
	case s.KeywordDensity >= 0.2:
		score += 0.10
	case s.KeywordDensity >= 0.1:
		score += 0.05
	}

	switch {
	case s.IndentConsist >= 0.5:
		score += 0.15
	case s.IndentConsist >= 0.3:
		score += 0.08
	}

	if s.LineLenStdDev >= 0.25 && s.LineLenStdDev <= 1.0 {
		score += 0.05
	}

	if s.Entropy >= 4.2 && s.Entropy <= 5.6 {
		score += 0.05
	}

	switch {
	case s.LineEntropySaw >= 0.65:
		score += 0.10
	case s.LineEntropySaw >= 0.5:
		score += 0.05
	}

	switch {
	case s.BracketBalance >= 0.7:
		score += 0.10
	case s.BracketBalance >= 0.4:
		score += 0.05
	}

	if s.CommentSignal > 0.5 {
		score += 0.05
	}

	switch {
	case s.MarkupSignal >= 0.6:
		score += 0.25
	case s.MarkupSignal >= 0.4:
		score += 0.18
	case s.MarkupSignal >= 0.2:
		score += 0.10
	}

	if score > 1.0 {
		score = 1.0
	}
	return score
}
