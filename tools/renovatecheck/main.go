// Command renovatecheck fails when a pin of deploy/compose/versions.env or the compiler's Himmelblau default is not
// matched by a customManagers pattern of renovate.json5, which would leave it silently outdated (plan M12h-2
// decision 3), or when a custom manager extracts nothing from its files. Patterns are matched the way Renovate does:
// against the whole file content, with the flags exactly as written (PDK-1130c). renovate.json5 must stay within JSON
// with comments and trailing commas.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"regexp"
	"strings"
)

type config struct {
	CustomManagers []manager `json:"customManagers"`
}

type manager struct {
	CustomType         string   `json:"customType"`
	ManagerFilePattern []string `json:"managerFilePatterns"`
	MatchStrings       []string `json:"matchStrings"`
}

// unmanagedPrefixes follow GITLEAKS_IMAGE through an existing make target, so the gitleaks pull request fails
// make scan-secrets-check until they are regenerated (plan M12h-2 decision 2).
var unmanagedPrefixes = []string{"GITLEAKS_DEFAULT_CONFIG_"}

var himmelblauLine = regexp.MustCompile(`"PADDOCK_HIMMELBLAU_VERSION", "[0-9.]+"`)

func main() {
	renovate := flag.String("renovate", "renovate.json5", "Renovate configuration")
	versions := flag.String("versions", "deploy/compose/versions.env", "pinned images")
	compiler := flag.String("compiler", "server/cmd/paddock-server/compiler.go", "file holding the Himmelblau default")
	workflows := flag.String("workflows", ".github/workflows", "directory of the workflow files")
	flag.Parse()

	if err := run(*renovate, *versions, *compiler, *workflows); err != nil {
		fmt.Fprintln(os.Stderr, "renovatecheck:", err)
		os.Exit(1)
	}
}

func run(renovatePath, versionsPath, compilerPath, workflowsDir string) error {
	raw, err := os.ReadFile(renovatePath) //nolint:gosec // the operator names the file to read
	if err != nil {
		return err
	}
	cfg, err := parseConfig(raw)
	if err != nil {
		return fmt.Errorf("%s: %w", renovatePath, err)
	}
	vers, err := os.ReadFile(versionsPath) //nolint:gosec // the operator names the file to read
	if err != nil {
		return err
	}
	comp, err := os.ReadFile(compilerPath) //nolint:gosec // the operator names the file to read
	if err != nil {
		return err
	}
	missing, err := uncovered(cfg, versionsPath, string(vers), compilerPath, string(comp))
	if err != nil {
		return err
	}
	if len(missing) > 0 {
		return fmt.Errorf("not matched by a customManagers pattern of %s:\n  %s", renovatePath, strings.Join(missing, "\n  "))
	}
	files := map[string]string{versionsPath: string(vers), compilerPath: string(comp)}
	entries, err := os.ReadDir(workflowsDir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		path := workflowsDir + "/" + e.Name()
		body, err := os.ReadFile(path) //nolint:gosec // path comes from the directory the operator names
		if err != nil {
			return err
		}
		files[path] = string(body)
	}
	idle, err := idleManagers(cfg, files)
	if err != nil {
		return err
	}
	if len(idle) > 0 {
		return fmt.Errorf("custom managers of %s that extract no dependency from their files:\n  %s", renovatePath, strings.Join(idle, "\n  "))
	}
	return nil
}

// stripJSON5 removes comments and trailing commas outside strings.
func stripJSON5(src []byte) []byte {
	var out []byte
	inString := false
	for i := 0; i < len(src); i++ {
		c := src[i]
		switch {
		case inString:
			out = append(out, c)
			if c == '\\' && i+1 < len(src) {
				i++
				out = append(out, src[i])
			} else if c == '"' {
				inString = false
			}
		case c == '"':
			inString = true
			out = append(out, c)
		case c == '/' && i+1 < len(src) && src[i+1] == '/':
			for i < len(src) && src[i] != '\n' {
				i++
			}
			out = append(out, '\n')
		case c == '/' && i+1 < len(src) && src[i+1] == '*':
			i += 2
			for i+1 < len(src) && (src[i] != '*' || src[i+1] != '/') {
				i++
			}
			i++
		default:
			out = append(out, c)
		}
	}
	return trailingComma.ReplaceAll(out, []byte("$1"))
}

var trailingComma = regexp.MustCompile(`,(\s*[}\]])`)

func parseConfig(raw []byte) (config, error) {
	var cfg config
	if err := json.Unmarshal(stripJSON5(raw), &cfg); err != nil {
		return cfg, fmt.Errorf("parse (the file must stay within JSON with comments and trailing commas): %w", err)
	}
	return cfg, nil
}

// patternMatches reports whether Renovate's "/regex/" file pattern matches path.
func patternMatches(pattern, path string) (bool, error) {
	if len(pattern) < 2 || pattern[0] != '/' || pattern[len(pattern)-1] != '/' {
		return false, fmt.Errorf("managerFilePatterns entry %q is not a /regex/", pattern)
	}
	re, err := regexp.Compile(pattern[1 : len(pattern)-1])
	if err != nil {
		return false, fmt.Errorf("managerFilePatterns %q: %w", pattern, err)
	}
	return re.MatchString(path), nil
}

// applies reports whether a regex manager is responsible for file.
func (m manager) applies(file string) (bool, error) {
	if m.CustomType != "regex" {
		return false, nil
	}
	for _, p := range m.ManagerFilePattern {
		ok, err := patternMatches(p, file)
		if err != nil || ok {
			return ok, err
		}
	}
	return false, nil
}

// matchSpans returns the byte spans in content that the matchStrings of m extract, compiled exactly as written:
// Renovate matches against the whole file, so an anchored pattern without (?m) matches nothing on a multi-line file.
func (m manager) matchSpans(content string) ([][]int, error) {
	var spans [][]int
	for _, s := range m.MatchStrings {
		re, err := regexp.Compile(s)
		if err != nil {
			return nil, fmt.Errorf("matchStrings %q: %w", s, err)
		}
		spans = append(spans, re.FindAllStringIndex(content, -1)...)
	}
	return spans, nil
}

// covered reports whether a regex manager of cfg that applies to file extracts the line of content that starts at
// offset start and ends at end.
func covered(cfg config, file, content string, start, end int) (bool, error) {
	for _, m := range cfg.CustomManagers {
		ok, err := m.applies(file)
		if err != nil {
			return false, err
		}
		if !ok {
			continue
		}
		spans, err := m.matchSpans(content)
		if err != nil {
			return false, err
		}
		for _, sp := range spans {
			if sp[0] < end && sp[1] > start {
				return true, nil
			}
		}
	}
	return false, nil
}

// idleManagers lists the regex managers that extract nothing from any of the files they apply to.
func idleManagers(cfg config, files map[string]string) ([]string, error) {
	var idle []string
	for i, m := range cfg.CustomManagers {
		if m.CustomType != "regex" {
			continue
		}
		total := 0
		for path, content := range files {
			ok, err := m.applies(path)
			if err != nil {
				return nil, err
			}
			if !ok {
				continue
			}
			spans, err := m.matchSpans(content)
			if err != nil {
				return nil, err
			}
			total += len(spans)
		}
		if total == 0 {
			idle = append(idle, fmt.Sprintf("customManagers[%d] %s", i, strings.Join(m.MatchStrings, " | ")))
		}
	}
	return idle, nil
}

// lines calls fn for every line of content with its byte span.
func lines(content string, fn func(line string, start, end int) error) error {
	start := 0
	for start <= len(content) {
		end := strings.IndexByte(content[start:], '\n')
		if end < 0 {
			end = len(content)
		} else {
			end += start
		}
		if err := fn(content[start:end], start, end); err != nil {
			return err
		}
		start = end + 1
	}
	return nil
}

func uncovered(cfg config, versionsPath, versions, compilerPath, compiler string) ([]string, error) {
	var missing []string
	err := lines(versions, func(raw string, start, end int) error {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || !strings.Contains(line, "=") || isUnmanaged(line) {
			return nil
		}
		ok, err := covered(cfg, versionsPath, versions, start, end)
		if err != nil {
			return err
		}
		if !ok {
			missing = append(missing, versionsPath+": "+line)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	found := false
	err = lines(compiler, func(raw string, start, end int) error {
		if !himmelblauLine.MatchString(raw) {
			return nil
		}
		found = true
		ok, err := covered(cfg, compilerPath, compiler, start, end)
		if err != nil {
			return err
		}
		if !ok {
			missing = append(missing, compilerPath+": "+strings.TrimSpace(raw))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, fmt.Errorf("%s: no PADDOCK_HIMMELBLAU_VERSION default found", compilerPath)
	}
	return missing, nil
}

func isUnmanaged(line string) bool {
	for _, p := range unmanagedPrefixes {
		if strings.HasPrefix(line, p) {
			return true
		}
	}
	return false
}
