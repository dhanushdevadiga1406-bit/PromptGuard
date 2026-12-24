package main

import (
	"fmt"
	"os"
	"regexp"
	"sync"

	"gopkg.in/yaml.v3"
)

// Config holds the Prompt Guard runtime configuration loaded from rules/config.yaml.
type Config struct {
	Server struct {
		Port              int    `yaml:"port"`
		UpstreamURL       string `yaml:"upstream_url"`
		UpstreamModel     string `yaml:"upstream_model"`
		UpstreamTimeoutMs int    `yaml:"upstream_timeout_ms"`
		MockUpstream      bool   `yaml:"mock_upstream"`
	} `yaml:"server"`

	Database struct {
		Path string `yaml:"path"`
	} `yaml:"database"`

	Classifier struct {
		Enabled   bool   `yaml:"enabled"`
		URL       string `yaml:"url"`
		TimeoutMs int    `yaml:"timeout_ms"`
	} `yaml:"classifier"`

	Thresholds struct {
		Block    float64 `yaml:"block"`
		Confirm  float64 `yaml:"confirm"`
		JudgeMin float64 `yaml:"judge_min"`
		JudgeMax float64 `yaml:"judge_max"`
	} `yaml:"thresholds"`

	LLMJudge struct {
		Enabled   bool   `yaml:"enabled"`
		URL       string `yaml:"url"`
		Model     string `yaml:"model"`
		TimeoutMs int    `yaml:"timeout_ms"`
	} `yaml:"llm_judge"`

	Trust struct {
		DefaultLevel        string   `yaml:"default_level"`
		SensitiveTools      []string `yaml:"sensitive_tools"`
		UntrustedToolAction string   `yaml:"untrusted_tool_action"`
	} `yaml:"trust"`

	OutputScan struct {
		Enabled      bool     `yaml:"enabled"`
		BlockOnLeak  bool     `yaml:"block_on_leak"`
		CanaryTokens []string `yaml:"canary_tokens"`
	} `yaml:"output_scan"`
}

// Rule defines a single regex-based detection rule.
type Rule struct {
	ID          string         `yaml:"id" json:"id"`
	Name        string         `yaml:"name" json:"name"`
	Category    string         `yaml:"category" json:"category"`
	Severity    string         `yaml:"severity" json:"severity"`
	Weight      float64        `yaml:"weight" json:"weight"`
	Pattern     string         `yaml:"pattern" json:"pattern"`
	Description string         `yaml:"description" json:"description"`
	Compiled    *regexp.Regexp `yaml:"-" json:"-"`
}

// RuleSet holds input and output detection rules parsed from patterns.yaml.
type RuleSet struct {
	InputRules  []Rule `yaml:"input_rules" json:"input_rules"`
	OutputRules []Rule `yaml:"output_rules" json:"output_rules"`
}

// RuleMatch represents a triggered rule with its metadata.
type RuleMatch struct {
	ID          string  `json:"id"`
	Name        string  `json:"name"`
	Category    string  `json:"category"`
	Severity    string  `json:"severity"`
	Weight      float64 `json:"weight"`
	Description string  `json:"description"`
}

// RuleEngine manages thread-safe loading, hot-reloading, and matching of YAML rules.
type RuleEngine struct {
	mu        sync.RWMutex
	rulesPath string
	ruleSet   *RuleSet
}

// LoadConfig reads and parses the YAML configuration file.
func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	if cfg.Server.Port == 0 {
		cfg.Server.Port = 8080
	}
	if cfg.Database.Path == "" {
		cfg.Database.Path = "./promptguard.db"
	}
	if cfg.Thresholds.Block == 0 {
		cfg.Thresholds.Block = 0.75
	}
	if cfg.Thresholds.Confirm == 0 {
		cfg.Thresholds.Confirm = 0.45
	}
	if cfg.Trust.DefaultLevel == "" {
		cfg.Trust.DefaultLevel = "untrusted"
	}
	return &cfg, nil
}

// NewRuleEngine initializes a RuleEngine and compiles all regex patterns.
func NewRuleEngine(rulesPath string) (*RuleEngine, error) {
	re := &RuleEngine{rulesPath: rulesPath}
	if err := re.Reload(); err != nil {
		return nil, err
	}
	return re, nil
}

// Reload re-reads patterns.yaml from disk and compiles all regexes atomically.
func (re *RuleEngine) Reload() error {
	data, err := os.ReadFile(re.rulesPath)
	if err != nil {
		return fmt.Errorf("read rules %s: %w", re.rulesPath, err)
	}
	var rs RuleSet
	if err := yaml.Unmarshal(data, &rs); err != nil {
		return fmt.Errorf("parse rules %s: %w", re.rulesPath, err)
	}

	for i := range rs.InputRules {
		compiled, err := regexp.Compile(rs.InputRules[i].Pattern)
		if err != nil {
			return fmt.Errorf("compile input rule %s: %w", rs.InputRules[i].ID, err)
		}
		rs.InputRules[i].Compiled = compiled
	}
	for i := range rs.OutputRules {
		compiled, err := regexp.Compile(rs.OutputRules[i].Pattern)
		if err != nil {
			return fmt.Errorf("compile output rule %s: %w", rs.OutputRules[i].ID, err)
		}
		rs.OutputRules[i].Compiled = compiled
	}

	re.mu.Lock()
	re.ruleSet = &rs
	re.mu.Unlock()
	return nil
}

// MatchInput evaluates all input rules against the given text.
func (re *RuleEngine) MatchInput(text string) []RuleMatch {
	re.mu.RLock()
	defer re.mu.RUnlock()
	return matchRules(re.ruleSet.InputRules, text)
}

// MatchOutput evaluates all output rules against the given text.
func (re *RuleEngine) MatchOutput(text string) []RuleMatch {
	re.mu.RLock()
	defer re.mu.RUnlock()
	return matchRules(re.ruleSet.OutputRules, text)
}

// GetRuleSet returns a snapshot of the currently loaded rules.
func (re *RuleEngine) GetRuleSet() RuleSet {
	re.mu.RLock()
	defer re.mu.RUnlock()
	return *re.ruleSet
}

func matchRules(rules []Rule, text string) []RuleMatch {
	var matches []RuleMatch
	for _, r := range rules {
		if r.Compiled != nil && r.Compiled.MatchString(text) {
			matches = append(matches, RuleMatch{
				ID:          r.ID,
				Name:        r.Name,
				Category:    r.Category,
				Severity:    r.Severity,
				Weight:      r.Weight,
				Description: r.Description,
			})
		}
	}
	return matches
}
