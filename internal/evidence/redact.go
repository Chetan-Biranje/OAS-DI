package evidence

import (
	"regexp"
	"strings"
)

type redactionRule struct {
	name string
	re   *regexp.Regexp
	repl string
}

var defaultRedactionRules = []redactionRule{
	{
		name: "private_key_block",
		re:   regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`),
		repl: "[REDACTED:PRIVATE_KEY]",
	},
	{
		name: "aws_access_key_id",
		re:   regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`),
		repl: "[REDACTED:AWS_KEY_ID]",
	},
	{
		name: "github_token",
		re:   regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b`),
		repl: "[REDACTED:GITHUB_TOKEN]",
	},
	{
		name: "openai_anthropic_key",
		re:   regexp.MustCompile(`\bsk-(?:ant-)?[A-Za-z0-9_-]{16,}\b`),
		repl: "[REDACTED:API_KEY]",
	},
	{
		name: "bearer_header",
		re:   regexp.MustCompile(`(?i)(authorization\s*:\s*bearer\s+)[A-Za-z0-9._~+/=-]{8,}`),
		repl: "${1}[REDACTED:BEARER_TOKEN]",
	},
	{
		name: "basic_auth_url",
		re:   regexp.MustCompile(`(https?://)[^/@\s:]+:[^/@\s]+@`),
		repl: "${1}[REDACTED:CREDS]@",
	},
}

// RedactResult summarizes redactions applied prior to sealing evidence.
type RedactResult struct {
	Sanitized string
	Count     int
	Types     []string
}

// RedactSecrets replaces common credential patterns with deterministic placeholders
// before evidence is sealed to WORM storage.
func RedactSecrets(input string) RedactResult {
	out := input
	total := 0
	var types []string

	for _, rule := range defaultRedactionRules {
		matches := rule.re.FindAllStringIndex(out, -1)
		if len(matches) == 0 {
			continue
		}
		out = rule.re.ReplaceAllString(out, rule.repl)
		total += len(matches)
		types = append(types, rule.name)
	}
	return RedactResult{
		Sanitized: out,
		Count:     total,
		Types:     types,
	}
}

// SealRedacted redacts known secret patterns and seals the sanitized payload.
func (s *Store) SealRedacted(raw string) (SealedRef, RedactResult, error) {
	res := RedactSecrets(raw)
	ref, err := s.Seal(strings.NewReader(res.Sanitized))
	return ref, res, err
}
