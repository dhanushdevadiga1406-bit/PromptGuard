package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/gorilla/mux"
)

// Server holds the HTTP router and dependencies for the Prompt Guard proxy and API.
type Server struct {
	cfg      *Config
	rules    *RuleEngine
	db       *Database
	detector *Detector
	router   *mux.Router
}

// NewServer constructs the HTTP server and registers all proxy and dashboard routes.
func NewServer(cfg *Config, rules *RuleEngine, db *Database, detector *Detector) *Server {
	s := &Server{
		cfg:      cfg,
		rules:    rules,
		db:       db,
		detector: detector,
		router:   mux.NewRouter(),
	}
	s.registerRoutes()
	return s
}

func (s *Server) registerRoutes() {
	s.router.Use(corsMiddleware)

	s.router.HandleFunc("/health", s.handleHealth).Methods(http.MethodGet, http.MethodOptions)
	s.router.HandleFunc("/api/scan", s.handleScan).Methods(http.MethodPost, http.MethodOptions)
	s.router.HandleFunc("/v1/chat/completions", s.handleChatCompletions).Methods(http.MethodPost, http.MethodOptions)
	s.router.HandleFunc("/api/logs", s.handleGetLogs).Methods(http.MethodGet, http.MethodOptions)
	s.router.HandleFunc("/api/stats", s.handleGetStats).Methods(http.MethodGet, http.MethodOptions)
	s.router.HandleFunc("/api/rules", s.handleGetRules).Methods(http.MethodGet, http.MethodOptions)
	s.router.HandleFunc("/api/rules/reload", s.handleReloadRules).Methods(http.MethodPost, http.MethodOptions)
}

// Handler returns the root http.Handler.
func (s *Server) Handler() http.Handler {
	return s.router
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "ok",
		"rules":  len(s.rules.GetRuleSet().InputRules),
	})
}

// handleScan evaluates a prompt (and optional mock/simulated LLM response) through the firewall.
func (s *Server) handleScan(w http.ResponseWriter, r *http.Request) {
	var body struct {
		SessionID  string   `json:"session_id"`
		TrustLevel string   `json:"trust_level"`
		Prompt     string   `json:"prompt"`
		ToolCalls  []string `json:"tool_calls"`
		LLMOutput  string   `json:"llm_output"`
		ForwardLLM bool     `json:"forward_llm"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}

	res := s.detector.EvaluateInput(ScanRequest{
		SessionID:  body.SessionID,
		TrustLevel: body.TrustLevel,
		Prompt:     body.Prompt,
		ToolCalls:  body.ToolCalls,
	})

	var llmResponse string
	if res.Decision == "allow" {
		if body.LLMOutput != "" {
			llmResponse = body.LLMOutput
		} else if body.ForwardLLM {
			llmResponse = s.forwardToUpstream(body.Prompt)
		}
		if llmResponse != "" {
			outDec, outReason, riskBoost := s.detector.ScanOutput(llmResponse)
			res.OutputDecision = outDec
			res.OutputReason = outReason
			if outDec == "block" {
				res.Decision = "block"
				res.Reason = "Output blocked: " + outReason
				if riskBoost > res.RiskScore {
					res.RiskScore = riskBoost
				}
				llmResponse = "[BLOCKED BY PROMPT GUARD OUTPUT SCANNER]"
			}
		}
	}

	trust := body.TrustLevel
	if trust == "" {
		trust = s.cfg.Trust.DefaultLevel
	}
	_, _ = s.db.InsertLog(LogEntry{
		SessionID:       body.SessionID,
		TrustLevel:      trust,
		Prompt:          body.Prompt,
		Decision:        res.Decision,
		RiskScore:       res.RiskScore,
		Reason:          res.Reason,
		AttackCategory:  res.AttackCategory,
		MatchedRules:    res.MatchedRules,
		ClassifierScore: res.ClassifierScore,
		JudgeUsed:       res.JudgeUsed,
		OutputDecision:  res.OutputDecision,
		OutputReason:    res.OutputReason,
		ToolCalls:       body.ToolCalls,
		LatencyMs:       res.LatencyMs,
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"decision":         res.Decision,
		"risk_score":       res.RiskScore,
		"reason":           res.Reason,
		"attack_category":  res.AttackCategory,
		"matched_rules":    res.MatchedRules,
		"classifier_score": res.ClassifierScore,
		"judge_used":       res.JudgeUsed,
		"output_decision":  res.OutputDecision,
		"output_reason":    res.OutputReason,
		"response":         llmResponse,
		"latency_ms":       res.LatencyMs,
	})
}

// handleChatCompletions provides an OpenAI-compatible proxy endpoint with input & output scanning.
func (s *Server) handleChatCompletions(w http.ResponseWriter, r *http.Request) {
	var payload struct {
		Model      string `json:"model"`
		SessionID  string `json:"session_id"`
		TrustLevel string `json:"trust_level"`
		Messages   []struct {
			Role    string `json:"role"`
			Content string `json:"content"`
		} `json:"messages"`
		Tools []struct {
			Function struct {
				Name string `json:"name"`
			} `json:"function"`
		} `json:"tools"`
	}
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid OpenAI chat payload"})
		return
	}

	var userTexts []string
	for _, m := range payload.Messages {
		if m.Role == "user" || m.Role == "tool" {
			userTexts = append(userTexts, m.Content)
		}
	}
	combinedPrompt := strings.Join(userTexts, "\n")

	var toolNames []string
	for _, t := range payload.Tools {
		if t.Function.Name != "" {
			toolNames = append(toolNames, t.Function.Name)
		}
	}

	res := s.detector.EvaluateInput(ScanRequest{
		SessionID:  payload.SessionID,
		TrustLevel: payload.TrustLevel,
		Prompt:     combinedPrompt,
		ToolCalls:  toolNames,
	})

	trust := payload.TrustLevel
	if trust == "" {
		trust = s.cfg.Trust.DefaultLevel
	}

	if res.Decision != "allow" {
		_, _ = s.db.InsertLog(LogEntry{
			SessionID:       payload.SessionID,
			TrustLevel:      trust,
			Prompt:          combinedPrompt,
			Decision:        res.Decision,
			RiskScore:       res.RiskScore,
			Reason:          res.Reason,
			AttackCategory:  res.AttackCategory,
			MatchedRules:    res.MatchedRules,
			ClassifierScore: res.ClassifierScore,
			JudgeUsed:       res.JudgeUsed,
			OutputDecision:  "skipped",
			ToolCalls:       toolNames,
			LatencyMs:       res.LatencyMs,
		})
		status := http.StatusForbidden
		if res.Decision == "confirm" {
			status = http.StatusPreconditionRequired
		}
		writeJSON(w, status, map[string]any{
			"error": map[string]any{
				"message":    fmt.Sprintf("Prompt Guard (%s): %s", res.Decision, res.Reason),
				"type":       "prompt_guard_" + res.Decision,
				"risk_score": res.RiskScore,
				"category":   res.AttackCategory,
			},
		})
		return
	}

	llmReply := s.forwardToUpstream(combinedPrompt)
	outDec, outReason, riskBoost := s.detector.ScanOutput(llmReply)
	res.OutputDecision = outDec
	res.OutputReason = outReason
	if outDec == "block" {
		res.Decision = "block"
		res.Reason = "Output blocked: " + outReason
		if riskBoost > res.RiskScore {
			res.RiskScore = riskBoost
		}
	}

	_, _ = s.db.InsertLog(LogEntry{
		SessionID:       payload.SessionID,
		TrustLevel:      trust,
		Prompt:          combinedPrompt,
		Decision:        res.Decision,
		RiskScore:       res.RiskScore,
		Reason:          res.Reason,
		AttackCategory:  res.AttackCategory,
		MatchedRules:    res.MatchedRules,
		ClassifierScore: res.ClassifierScore,
		JudgeUsed:       res.JudgeUsed,
		OutputDecision:  res.OutputDecision,
		OutputReason:    res.OutputReason,
		ToolCalls:       toolNames,
		LatencyMs:       res.LatencyMs,
	})

	if outDec == "block" {
		writeJSON(w, http.StatusForbidden, map[string]any{
			"error": map[string]any{
				"message":    "Prompt Guard blocked LLM output: " + outReason,
				"type":       "prompt_guard_output_block",
				"risk_score": res.RiskScore,
			},
		})
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"id":      fmt.Sprintf("pg-%d", time.Now().UnixNano()),
		"object":  "chat.completion",
		"model":   payload.Model,
		"choices": []map[string]any{{"index": 0, "message": map[string]string{"role": "assistant", "content": llmReply}, "finish_reason": "stop"}},
		"prompt_guard": map[string]any{
			"decision":        res.Decision,
			"risk_score":      res.RiskScore,
			"output_decision": res.OutputDecision,
			"latency_ms":      res.LatencyMs,
		},
	})
}

func (s *Server) forwardToUpstream(prompt string) string {
	apiKey := os.Getenv("GROQ_API_KEY")
	if apiKey == "" {
		apiKey = os.Getenv("OPENAI_API_KEY")
	}
	if s.cfg.Server.UpstreamURL == "" || s.cfg.Server.MockUpstream {
		return fmt.Sprintf("[Mock LLM] Safely processed prompt (%d chars).", len(prompt))
	}
	if apiKey == "" {
		return fmt.Sprintf("[Mock LLM - set GROQ_API_KEY to enable Groq] Safely processed prompt (%d chars).", len(prompt))
	}

	model := s.cfg.Server.UpstreamModel
	if model == "" {
		model = "llama-3.3-70b-versatile"
	}

	reqBody, _ := json.Marshal(map[string]any{
		"model":    model,
		"messages": []map[string]string{{"role": "user", "content": prompt}},
	})
	timeout := time.Duration(s.cfg.Server.UpstreamTimeoutMs) * time.Millisecond
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	client := &http.Client{Timeout: timeout}
	req, err := http.NewRequest(http.MethodPost, s.cfg.Server.UpstreamURL, bytes.NewReader(reqBody))
	if err != nil {
		return "[Upstream Error] " + err.Error()
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+apiKey)
	resp, err := client.Do(req)
	if err != nil {
		return "[Upstream Error] " + err.Error()
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)

	var parsed struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(raw, &parsed); err == nil && len(parsed.Choices) > 0 {
		return parsed.Choices[0].Message.Content
	}
	return string(raw)
}

func (s *Server) handleGetLogs(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	decision := r.URL.Query().Get("decision")

	logs, err := s.db.GetLogs(limit, offset, decision)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"logs": logs})
}

func (s *Server) handleGetStats(w http.ResponseWriter, r *http.Request) {
	stats, err := s.db.GetStats()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, stats)
}

func (s *Server) handleGetRules(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.rules.GetRuleSet())
}

func (s *Server) handleReloadRules(w http.ResponseWriter, r *http.Request) {
	if err := s.rules.Reload(); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	rs := s.rules.GetRuleSet()
	writeJSON(w, http.StatusOK, map[string]any{
		"status":       "reloaded",
		"input_rules":  len(rs.InputRules),
		"output_rules": len(rs.OutputRules),
	})
}

func corsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}
