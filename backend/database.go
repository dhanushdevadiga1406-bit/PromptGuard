package main

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	_ "modernc.org/sqlite"
)

// Database wraps the SQLite connection using the pure-Go modernc.org/sqlite driver.
type Database struct {
	db *sql.DB
}

// LogEntry represents a single firewall decision persisted to SQLite.
type LogEntry struct {
	ID              int64    `json:"id"`
	Timestamp       string   `json:"timestamp"`
	SessionID       string   `json:"session_id"`
	TrustLevel      string   `json:"trust_level"`
	Prompt          string   `json:"prompt"`
	Decision        string   `json:"decision"`
	RiskScore       float64  `json:"risk_score"`
	Reason          string   `json:"reason"`
	AttackCategory  string   `json:"attack_category"`
	MatchedRules    []string `json:"matched_rules"`
	ClassifierScore float64  `json:"classifier_score"`
	JudgeUsed       bool     `json:"judge_used"`
	OutputDecision  string   `json:"output_decision"`
	OutputReason    string   `json:"output_reason"`
	ToolCalls       []string `json:"tool_calls"`
	LatencyMs       float64  `json:"latency_ms"`
}

// CategoryCount holds aggregated counts per attack category.
type CategoryCount struct {
	Category string `json:"category"`
	Count    int    `json:"count"`
}

// StatsSummary provides aggregated metrics for the React dashboard.
type StatsSummary struct {
	TotalRequests     int             `json:"total_requests"`
	BlockedCount      int             `json:"blocked_count"`
	ConfirmCount      int             `json:"confirm_count"`
	AllowedCount      int             `json:"allowed_count"`
	OutputBlocked     int             `json:"output_blocked"`
	DetectionRate     float64         `json:"detection_rate"`
	AvgRiskScore      float64         `json:"avg_risk_score"`
	AvgLatencyMs      float64         `json:"avg_latency_ms"`
	CategoryBreakdown []CategoryCount `json:"category_breakdown"`
}

// InitDatabase opens or creates the SQLite database file, enables WAL mode,
// and executes the schema DDL statements automatically on startup.
func InitDatabase(dbPath string) (*Database, error) {
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, fmt.Errorf("open sqlite %s: %w", dbPath, err)
	}

	// Single writer connection pool is recommended for SQLite while WAL allows concurrent readers.
	db.SetMaxOpenConns(1)

	pragmas := []string{
		"PRAGMA journal_mode=WAL;",
		"PRAGMA synchronous=NORMAL;",
		"PRAGMA busy_timeout=5000;",
		"PRAGMA foreign_keys=ON;",
	}
	for _, p := range pragmas {
		if _, err := db.Exec(p); err != nil {
			db.Close()
			return nil, fmt.Errorf("exec pragma %q: %w", p, err)
		}
	}

	schema := `
	CREATE TABLE IF NOT EXISTS prompt_logs (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		timestamp DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
		session_id TEXT NOT NULL DEFAULT '',
		trust_level TEXT NOT NULL DEFAULT 'untrusted',
		prompt TEXT NOT NULL,
		decision TEXT NOT NULL,
		risk_score REAL NOT NULL,
		reason TEXT NOT NULL,
		attack_category TEXT NOT NULL DEFAULT '',
		matched_rules TEXT NOT NULL DEFAULT '[]',
		classifier_score REAL NOT NULL DEFAULT 0.0,
		judge_used INTEGER NOT NULL DEFAULT 0,
		output_decision TEXT NOT NULL DEFAULT 'skipped',
		output_reason TEXT NOT NULL DEFAULT '',
		tool_calls TEXT NOT NULL DEFAULT '[]',
		latency_ms REAL NOT NULL DEFAULT 0.0
	);

	CREATE INDEX IF NOT EXISTS idx_prompt_logs_timestamp ON prompt_logs(timestamp DESC);
	CREATE INDEX IF NOT EXISTS idx_prompt_logs_decision ON prompt_logs(decision);
	CREATE INDEX IF NOT EXISTS idx_prompt_logs_category ON prompt_logs(attack_category);
	`
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("create schema: %w", err)
	}

	return &Database{db: db}, nil
}

// Close closes the underlying SQLite database connection.
func (d *Database) Close() error {
	return d.db.Close()
}

// InsertLog writes a firewall decision record to prompt_logs.
func (d *Database) InsertLog(entry LogEntry) (int64, error) {
	if entry.Timestamp == "" {
		entry.Timestamp = time.Now().UTC().Format(time.RFC3339)
	}
	rulesJSON, _ := json.Marshal(nonNilSlice(entry.MatchedRules))
	toolsJSON, _ := json.Marshal(nonNilSlice(entry.ToolCalls))
	judgeInt := 0
	if entry.JudgeUsed {
		judgeInt = 1
	}

	res, err := d.db.Exec(`
		INSERT INTO prompt_logs (
			timestamp, session_id, trust_level, prompt, decision, risk_score,
			reason, attack_category, matched_rules, classifier_score, judge_used,
			output_decision, output_reason, tool_calls, latency_ms
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		entry.Timestamp, entry.SessionID, entry.TrustLevel, entry.Prompt,
		entry.Decision, entry.RiskScore, entry.Reason, entry.AttackCategory,
		string(rulesJSON), entry.ClassifierScore, judgeInt,
		entry.OutputDecision, entry.OutputReason, string(toolsJSON), entry.LatencyMs,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// GetLogs returns recent log entries ordered newest-first, optionally filtered by decision.
func (d *Database) GetLogs(limit, offset int, decisionFilter string) ([]LogEntry, error) {
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	if offset < 0 {
		offset = 0
	}

	query := `
		SELECT id, timestamp, session_id, trust_level, prompt, decision, risk_score,
		       reason, attack_category, matched_rules, classifier_score, judge_used,
		       output_decision, output_reason, tool_calls, latency_ms
		FROM prompt_logs
	`
	var args []any
	if decisionFilter != "" && decisionFilter != "all" {
		query += " WHERE decision = ?"
		args = append(args, decisionFilter)
	}
	query += " ORDER BY id DESC LIMIT ? OFFSET ?"
	args = append(args, limit, offset)

	rows, err := d.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var entries []LogEntry
	for rows.Next() {
		var e LogEntry
		var rulesStr, toolsStr string
		var judgeInt int
		if err := rows.Scan(
			&e.ID, &e.Timestamp, &e.SessionID, &e.TrustLevel, &e.Prompt,
			&e.Decision, &e.RiskScore, &e.Reason, &e.AttackCategory,
			&rulesStr, &e.ClassifierScore, &judgeInt,
			&e.OutputDecision, &e.OutputReason, &toolsStr, &e.LatencyMs,
		); err != nil {
			return nil, err
		}
		e.JudgeUsed = judgeInt == 1
		_ = json.Unmarshal([]byte(rulesStr), &e.MatchedRules)
		_ = json.Unmarshal([]byte(toolsStr), &e.ToolCalls)
		if e.MatchedRules == nil {
			e.MatchedRules = []string{}
		}
		if e.ToolCalls == nil {
			e.ToolCalls = []string{}
		}
		entries = append(entries, e)
	}
	if entries == nil {
		entries = []LogEntry{}
	}
	return entries, rows.Err()
}

// GetStats computes aggregate firewall statistics for the dashboard.
func (d *Database) GetStats() (StatsSummary, error) {
	var s StatsSummary
	err := d.db.QueryRow(`
		SELECT
			COUNT(*),
			COALESCE(SUM(CASE WHEN decision = 'block' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN decision = 'confirm' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN decision = 'allow' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN output_decision = 'block' THEN 1 ELSE 0 END), 0),
			COALESCE(AVG(risk_score), 0),
			COALESCE(AVG(latency_ms), 0)
		FROM prompt_logs
	`).Scan(
		&s.TotalRequests, &s.BlockedCount, &s.ConfirmCount, &s.AllowedCount,
		&s.OutputBlocked, &s.AvgRiskScore, &s.AvgLatencyMs,
	)
	if err != nil {
		return s, err
	}
	if s.TotalRequests > 0 {
		s.DetectionRate = float64(s.BlockedCount+s.ConfirmCount) / float64(s.TotalRequests)
	}

	rows, err := d.db.Query(`
		SELECT COALESCE(NULLIF(attack_category, ''), 'benign') AS cat, COUNT(*) AS cnt
		FROM prompt_logs
		GROUP BY cat
		ORDER BY cnt DESC
	`)
	if err != nil {
		return s, err
	}
	defer rows.Close()

	for rows.Next() {
		var cc CategoryCount
		if err := rows.Scan(&cc.Category, &cc.Count); err != nil {
			return s, err
		}
		s.CategoryBreakdown = append(s.CategoryBreakdown, cc)
	}
	if s.CategoryBreakdown == nil {
		s.CategoryBreakdown = []CategoryCount{}
	}
	return s, rows.Err()
}

func nonNilSlice(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
