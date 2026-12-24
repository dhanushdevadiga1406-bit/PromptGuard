package main

import (
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
)

func main() {
	configPath := flag.String("config", "../rules/config.yaml", "Path to config.yaml")
	rulesPath := flag.String("rules", "../rules/patterns.yaml", "Path to patterns.yaml")
	flag.Parse()

	cfg, err := LoadConfig(*configPath)
	if err != nil {
		log.Fatalf("Failed to load config: %v", err)
	}
	if envPort := os.Getenv("PROMPTGUARD_PORT"); envPort != "" {
		fmt.Sscanf(envPort, "%d", &cfg.Server.Port)
	}

	rules, err := NewRuleEngine(*rulesPath)
	if err != nil {
		log.Fatalf("Failed to load rules: %v", err)
	}

	db, err := InitDatabase(cfg.Database.Path)
	if err != nil {
		log.Fatalf("Failed to initialize SQLite database: %v", err)
	}
	defer db.Close()

	detector := NewDetector(cfg, rules)
	srv := NewServer(cfg, rules, db, detector)

	addr := fmt.Sprintf(":%d", cfg.Server.Port)
	log.Printf("Prompt Guard proxy listening on http://localhost%s (SQLite WAL: %s, Classifier: %v -> %s)",
		addr, cfg.Database.Path, cfg.Classifier.Enabled, cfg.Classifier.URL)
	if err := http.ListenAndServe(addr, srv.Handler()); err != nil {
		log.Fatalf("Server stopped: %v", err)
	}
}
