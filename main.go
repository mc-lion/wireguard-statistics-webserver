package main

import (
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/go-sql-driver/mysql"
	_ "github.com/go-sql-driver/mysql"
	"gopkg.in/yaml.v3"
)

// ============================================================================
// 1. CONFIGURATION STRUCTURES
// ============================================================================

// Config represents the full YAML configuration structure.
type Config struct {
	Database struct {
		Driver   string `yaml:"driver"`
		Host     string `yaml:"host"`
		Port     int    `yaml:"port"`
		User     string `yaml:"user"`
		Password string `yaml:"password"`
		Name     string `yaml:"name"`
		TLS      struct {
			Enabled            bool   `yaml:"enabled"`
			CACert             string `yaml:"ca_cert"`
			ClientCert         string `yaml:"client_cert"`
			ClientKey          string `yaml:"client_key"`
			ServerName         string `yaml:"server_name"`
			InsecureSkipVerify bool   `yaml:"insecure_skip_verify"`
		} `yaml:"tls"`
	} `yaml:"database"`

	WireGuard struct {
		Interfaces []string `yaml:"interfaces"`
	} `yaml:"wireguard"`

	Collection struct {
		Interval               int  `yaml:"interval"`
		EnableDailyAggregation bool `yaml:"enable_daily_aggregation"`
		Verbose                bool `yaml:"verbose"`
	} `yaml:"collection"`

	Web struct {
		Port       int    `yaml:"port"`
		Host       string `yaml:"host"`
		StaticPath string `yaml:"static_path"` // Path to static files directory
		UsersFile  string `yaml:"users_file"`  // Path to users mapping file
	} `yaml:"web"`
}

// ============================================================================
// 2. USER MAPPING STRUCTURES (from users.yaml)
// ============================================================================

// User represents a client with human-readable information.
type User struct {
	PublicKey   string `yaml:"public_key"`
	Name        string `yaml:"name"`
	Description string `yaml:"description,omitempty"`
	Email       string `yaml:"email,omitempty"`
	Department  string `yaml:"department,omitempty"`
}

// UsersFile represents the root structure of users.yaml.
type UsersFile struct {
	Users []User `yaml:"users"`
}

// UserMapping provides fast lookup from public key to user info.
type UserMapping struct {
	mu    sync.RWMutex
	users map[string]User // key: public_key
}

// ============================================================================
// 3. DATA MODELS (JSON responses)
// ============================================================================

// PeerStatus represents the latest state of a WireGuard peer with user info.
type PeerStatus struct {
	PublicKey   string    `json:"publicKey"`
	UserName    string    `json:"userName"`   // Human-readable name from users.yaml
	UserEmail   string    `json:"userEmail"`  // Optional email
	Department  string    `json:"department"` // Optional department
	Interface   string    `json:"interface"`
	IsConnected bool      `json:"isConnected"`
	LastSeen    time.Time `json:"lastSeen"`
}

// TrafficPoint represents a single data point for the traffic chart.
type TrafficPoint struct {
	Time time.Time `json:"time"`
	Rx   int64     `json:"rx"`
	Tx   int64     `json:"tx"`
}

// TopPeer represents traffic ranking for a single peer with user info.
type TopPeer struct {
	PublicKey    string `json:"publicKey"`
	UserName     string `json:"userName"`
	TotalTraffic int64  `json:"totalTraffic"`
}

// ============================================================================
// 4. GLOBAL VARIABLES
// ============================================================================

var (
	db          *sql.DB
	config      Config
	userMapping UserMapping
	staticDir   string // Path to static files directory
	usersFile   string // Path to users mapping file
)

// ============================================================================
// 5. CONSTANTS
// ============================================================================

const (
	// Default configuration file names
	defaultConfigFile = "config.yaml"
	defaultUsersFile  = "users.yaml"
	defaultStaticPath = "./static"

	// Environment variable names (only for main config)
	envConfigFile = "WIREGUARD_STATS_CONFIG"
)

// ============================================================================
// 6. MAIN ENTRY POINT
// ============================================================================

func main() {
	// Load configuration from config.yaml (with environment override)
	configPath := getConfigPath()
	if err := loadConfig(configPath); err != nil {
		log.Fatalf("Failed to load config from %s: %v", configPath, err)
	}
	log.Printf("✅ Configuration loaded from: %s", configPath)

	// Get users file path from config
	usersFile = config.Web.UsersFile
	if usersFile == "" {
		usersFile = defaultUsersFile
		log.Printf("Using default users file path: %s", usersFile)
	} else {
		log.Printf("Using users file from config: %s", usersFile)
	}

	// Load user mapping from users.yaml
	if err := loadUsers(usersFile); err != nil {
		if os.IsNotExist(err) {
			log.Printf("ℹ️  Users file not found at %s, using public keys as names", usersFile)
		} else {
			log.Printf("⚠️  Warning: Failed to load users.yaml: %v", err)
			log.Println("   Using public keys as names")
		}
	} else {
		log.Printf("✅ Loaded %d user mappings from: %s", len(userMapping.users), usersFile)
	}

	// Initialize static files directory
	if err := initStaticDir(); err != nil {
		log.Fatalf("Failed to initialize static directory: %v", err)
	}
	log.Printf("✅ Static directory initialized: %s", staticDir)

	// Initialize the database connection
	if err := initDatabase(); err != nil {
		log.Fatalf("Failed to initialize database: %v", err)
	}
	defer db.Close()
	log.Println("✅ MySQL connection established successfully")

	// ------------------------------------------------------------------------
	// ROUTE REGISTRATION
	// ------------------------------------------------------------------------

	// API endpoints
	http.HandleFunc("/api/peers", handlePeers)
	http.HandleFunc("/api/peer/", handlePeerRoutes)
	http.HandleFunc("/api/top", handleTopPeers)
	http.HandleFunc("/api/users", handleUsers)

	// Static frontend (serves files from static directory)
	http.HandleFunc("/", handleStatic)

	// Start the HTTP server
	host := config.Web.Host
	if host == "" {
		host = "0.0.0.0"
	}
	port := config.Web.Port
	if port == 0 {
		port = 8080
	}
	addr := fmt.Sprintf("%s:%d", host, port)

	log.Printf("🚀 Web server starting on http://%s", addr)
	log.Printf("📊 Open your browser and navigate to http://%s", addr)
	if err := http.ListenAndServe(addr, nil); err != nil {
		log.Fatalf("Server failed: %v", err)
	}
}

// ============================================================================
// 7. CONFIGURATION FILE PATH RESOLUTION
// ============================================================================

// getConfigPath returns the path to the configuration file.
// Priority: environment variable > command line argument > default value
func getConfigPath() string {
	// Check environment variable (same as collector)
	if configPath := os.Getenv(envConfigFile); configPath != "" {
		log.Printf("Using config from environment variable %s: %s", envConfigFile, configPath)
		return configPath
	}

	// Check command line argument
	if len(os.Args) > 1 {
		log.Printf("Using config from command line argument: %s", os.Args[1])
		return os.Args[1]
	}

	// Default value
	log.Printf("Using default config path: %s", defaultConfigFile)
	return defaultConfigFile
}

// ============================================================================
// 8. CONFIGURATION LOADING
// ============================================================================

// loadConfig reads and parses the YAML configuration file.
func loadConfig(filename string) error {
	data, err := os.ReadFile(filename)
	if err != nil {
		return fmt.Errorf("error reading config file %s: %w", filename, err)
	}

	if err := yaml.Unmarshal(data, &config); err != nil {
		return fmt.Errorf("error parsing config file %s: %w", filename, err)
	}

	if config.Database.Driver == "" {
		return fmt.Errorf("database driver not specified in config")
	}

	if config.Database.Driver != "mysql" {
		return fmt.Errorf("unsupported driver: %s (only mysql is supported)", config.Database.Driver)
	}

	log.Printf("Config loaded: DB=%s@%s:%d/%s",
		config.Database.User,
		config.Database.Host,
		config.Database.Port,
		config.Database.Name,
	)

	if config.Web.StaticPath != "" {
		log.Printf("Static path: %s", config.Web.StaticPath)
	}
	if config.Web.UsersFile != "" {
		log.Printf("Users file: %s", config.Web.UsersFile)
	}

	return nil
}

// ============================================================================
// 9. USER MAPPING LOADING
// ============================================================================

// loadUsers reads and parses the users.yaml file.
// Returns error if file cannot be read or parsed.
// If file is empty or has no users, returns nil (empty mapping).
func loadUsers(filename string) error {
	data, err := os.ReadFile(filename)
	if err != nil {
		return err // Return the error so caller can check os.IsNotExist
	}

	var usersFile UsersFile
	if err := yaml.Unmarshal(data, &usersFile); err != nil {
		return fmt.Errorf("error parsing users.yaml: %w", err)
	}

	// Build the mapping for fast lookup
	userMapping.mu.Lock()
	defer userMapping.mu.Unlock()

	userMapping.users = make(map[string]User)
	for _, user := range usersFile.Users {
		if user.PublicKey == "" {
			log.Printf("⚠️  Skipping user with empty public_key: %+v", user)
			continue
		}
		if user.Name == "" {
			log.Printf("⚠️  User with public_key %s has empty name, using public key", user.PublicKey)
			user.Name = user.PublicKey
		}
		userMapping.users[user.PublicKey] = user
	}

	if len(userMapping.users) == 0 {
		log.Println("ℹ️  No user mappings found in users.yaml")
	}

	return nil
}

// getUserByPublicKey returns the user info for a given public key.
// If not found, returns a default User with the public key as name.
func getUserByPublicKey(pubkey string) User {
	userMapping.mu.RLock()
	defer userMapping.mu.RUnlock()

	if user, exists := userMapping.users[pubkey]; exists {
		return user
	}

	// Return a default user with the public key as name
	return User{
		PublicKey:   pubkey,
		Name:        pubkey, // Use full public key as name
		Description: "No user mapping found",
	}
}

// ============================================================================
// 10. STATIC DIRECTORY INITIALIZATION
// ============================================================================

// initStaticDir initializes the static files directory.
// It uses the path specified in config.Web.StaticPath or the default.
// Returns error if the directory does not exist or cannot be accessed.
func initStaticDir() error {
	staticPath := config.Web.StaticPath
	if staticPath == "" {
		staticPath = defaultStaticPath
		log.Printf("Using default static path: %s", staticPath)
	}

	// Check if the directory exists
	info, err := os.Stat(staticPath)
	if err != nil {
		return fmt.Errorf("static directory not found at %s: %w", staticPath, err)
	}

	if !info.IsDir() {
		return fmt.Errorf("static path %s is not a directory", staticPath)
	}

	// Check if index.html exists in the directory
	indexPath := filepath.Join(staticPath, "index.html")
	if _, err := os.Stat(indexPath); err != nil {
		log.Printf("⚠️  Warning: index.html not found in %s", staticPath)
		log.Println("   Make sure your static files are properly placed")
	} else {
		log.Printf("✅ Found index.html in static directory")
	}

	staticDir = staticPath
	return nil
}

// ============================================================================
// 11. DATABASE INITIALIZATION (with TLS support)
// ============================================================================

// initDatabase creates the MySQL connection with optional x509 certificate support.
func initDatabase() error {
	dsn := fmt.Sprintf("%s:%s@tcp(%s:%d)/%s?parseTime=true&timeout=10s&readTimeout=30s&writeTimeout=30s",
		config.Database.User,
		config.Database.Password,
		config.Database.Host,
		config.Database.Port,
		config.Database.Name,
	)

	if config.Database.TLS.Enabled {
		tlsConfig, err := createTLSConfig()
		if err != nil {
			return fmt.Errorf("failed to create TLS config: %w", err)
		}

		tlsConfigName := "custom-mysql-tls"
		if err := mysql.RegisterTLSConfig(tlsConfigName, tlsConfig); err != nil {
			if !strings.Contains(err.Error(), "already registered") {
				return fmt.Errorf("failed to register TLS config: %w", err)
			}
		}

		dsn += fmt.Sprintf("&tls=%s", tlsConfigName)
		log.Printf("TLS enabled for MySQL connection")
	}

	var err error
	db, err = sql.Open("mysql", dsn)
	if err != nil {
		return fmt.Errorf("error opening database: %w", err)
	}

	db.SetMaxOpenConns(10)
	db.SetMaxIdleConns(5)
	db.SetConnMaxLifetime(5 * time.Minute)

	if err := db.Ping(); err != nil {
		return fmt.Errorf("error connecting to database: %w", err)
	}

	return nil
}

// createTLSConfig creates a TLS configuration for MySQL x509 authentication.
func createTLSConfig() (*tls.Config, error) {
	caCert, err := os.ReadFile(config.Database.TLS.CACert)
	if err != nil {
		return nil, fmt.Errorf("failed to read CA certificate: %w", err)
	}

	caCertPool := x509.NewCertPool()
	if !caCertPool.AppendCertsFromPEM(caCert) {
		return nil, fmt.Errorf("failed to parse CA certificate")
	}

	clientCert, err := tls.LoadX509KeyPair(
		config.Database.TLS.ClientCert,
		config.Database.TLS.ClientKey,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to load client certificate/key pair: %w", err)
	}

	serverName := config.Database.TLS.ServerName
	if serverName == "" {
		serverName = config.Database.Host
	}

	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{clientCert},
		RootCAs:      caCertPool,
		ServerName:   serverName,
		MinVersion:   tls.VersionTLS12,

		VerifyPeerCertificate: func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error {
			if len(verifiedChains) > 0 {
				return nil
			}

			opts := x509.VerifyOptions{
				Roots:         caCertPool,
				CurrentTime:   time.Now(),
				Intermediates: x509.NewCertPool(),
				KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			}

			if len(rawCerts) == 0 {
				return fmt.Errorf("no server certificate provided")
			}

			serverCert, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return fmt.Errorf("failed to parse server certificate: %w", err)
			}

			for _, rawCert := range rawCerts[1:] {
				cert, err := x509.ParseCertificate(rawCert)
				if err != nil {
					continue
				}
				opts.Intermediates.AddCert(cert)
			}

			if serverName != "" && serverCert.Subject.CommonName == serverName {
				opts.DNSName = ""
			}

			_, err = serverCert.Verify(opts)
			return err
		},
	}

	log.Println("TLS configuration created (legacy certificate support enabled)")
	return tlsConfig, nil
}

// ============================================================================
// 12. ROUTE HANDLERS
// ============================================================================

// handlePeers returns a list of all peers with their latest connection status
// and user information from users.yaml.
func handlePeers(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	rows, err := db.Query(`
		SELECT 
			p.peer_public_key,
			p.interface_name,
			p.is_connected,
			p.collected_at
		FROM peer_stats p
		INNER JOIN (
			SELECT peer_public_key, MAX(collected_at) as max_time
			FROM peer_stats
			GROUP BY peer_public_key
		) latest ON p.peer_public_key = latest.peer_public_key 
			AND p.collected_at = latest.max_time
		ORDER BY p.interface_name, p.peer_public_key
	`)
	if err != nil {
		log.Printf("Query error: %v", err)
		http.Error(w, "Database query failed", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	var peers []PeerStatus
	for rows.Next() {
		var pubkey, iface string
		var connected bool
		var lastSeen time.Time

		err := rows.Scan(&pubkey, &iface, &connected, &lastSeen)
		if err != nil {
			log.Printf("Row scan error: %v", err)
			continue
		}

		// Get user info from mapping
		user := getUserByPublicKey(pubkey)

		peers = append(peers, PeerStatus{
			PublicKey:   pubkey,
			UserName:    user.Name,
			UserEmail:   user.Email,
			Department:  user.Department,
			Interface:   iface,
			IsConnected: connected,
			LastSeen:    lastSeen,
		})
	}

	if err = rows.Err(); err != nil {
		log.Printf("Rows iteration error: %v", err)
		http.Error(w, "Data processing failed", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(peers); err != nil {
		log.Printf("JSON encoding error: %v", err)
	}
}

// handlePeerRoutes dispatches requests to /api/peer/{pubkey}/stats or /status
func handlePeerRoutes(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Полный путь: /api/peer/.../stats или /api/peer/.../status
	path := r.URL.Path

	// Определяем, какое действие запрошено
	var action string
	var pubkey string

	if strings.HasSuffix(path, "/stats") {
		action = "stats"
		// Извлекаем ключ: удаляем префикс "/api/peer/" и суффикс "/stats"
		base := strings.TrimPrefix(path, "/api/peer/")
		pubkey = strings.TrimSuffix(base, "/stats")
	} else if strings.HasSuffix(path, "/status") {
		action = "status"
		base := strings.TrimPrefix(path, "/api/peer/")
		pubkey = strings.TrimSuffix(base, "/status")
	} else {
		http.Error(w, "Invalid URL. Use /api/peer/{pubkey}/stats or /status", http.StatusBadRequest)
		return
	}

	// Проверяем, что ключ не пустой
	if pubkey == "" {
		http.Error(w, "Missing peer public key", http.StatusBadRequest)
		return
	}

	log.Printf("Peer route: pubkey=%s, action=%s", pubkey, action)

	switch action {
	case "stats":
		handlePeerStats(w, r, pubkey)
	case "status":
		handlePeerStatus(w, r, pubkey)
	default:
		http.Error(w, "Unknown action", http.StatusBadRequest)
	}
}

// handlePeerStats returns traffic data for a specific peer over a time period.
// Query parameter: ?range=1h|24h|7d|30d|90d (default 7d)
func handlePeerStats(w http.ResponseWriter, r *http.Request, pubkey string) {
	// Get the range parameter
	rangeParam := r.URL.Query().Get("range")
	if rangeParam == "" {
		rangeParam = "7d"
	}
	log.Printf("Peer stats requested: pubkey=%s, range=%s", pubkey, rangeParam)

	// Parse the range and build SQL interval
	var interval string
	switch rangeParam {
	case "1h":
		interval = "INTERVAL 1 HOUR"
	case "24h", "1d":
		interval = "INTERVAL 1 DAY"
	case "7d":
		interval = "INTERVAL 7 DAY"
	case "30d":
		interval = "INTERVAL 30 DAY"
	case "90d":
		interval = "INTERVAL 90 DAY"
	default:
		interval = "INTERVAL 7 DAY"
	}

	query := fmt.Sprintf(`
		SELECT 
			collected_at,
			rx_bytes,
			tx_bytes
		FROM peer_stats
		WHERE peer_public_key = ?
		  AND collected_at > NOW() - %s
		ORDER BY collected_at ASC
	`, interval)

	rows, err := db.Query(query, pubkey)
	if err != nil {
		log.Printf("Stats query error: %v", err)
		http.Error(w, "Database query failed", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	var points []TrafficPoint
	for rows.Next() {
		var p TrafficPoint
		if err := rows.Scan(&p.Time, &p.Rx, &p.Tx); err != nil {
			log.Printf("Scan error: %v", err)
			continue
		}
		points = append(points, p)
	}

	if err = rows.Err(); err != nil {
		log.Printf("Rows iteration error: %v", err)
		http.Error(w, "Data processing failed", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(points); err != nil {
		log.Printf("JSON encoding error: %v", err)
	}
}

// handlePeerStatus returns the latest online status for a specific peer.
func handlePeerStatus(w http.ResponseWriter, r *http.Request, pubkey string) {
	var isConnected bool
	var lastHandshake *time.Time
	var collectedAt time.Time

	err := db.QueryRow(`
		SELECT is_connected, last_handshake, collected_at
		FROM peer_stats
		WHERE peer_public_key = ?
		ORDER BY collected_at DESC
		LIMIT 1
	`, pubkey).Scan(&isConnected, &lastHandshake, &collectedAt)

	if err != nil {
		if err == sql.ErrNoRows {
			http.Error(w, "Peer not found", http.StatusNotFound)
			return
		}
		log.Printf("Status query error: %v", err)
		http.Error(w, "Database query failed", http.StatusInternalServerError)
		return
	}

	if lastHandshake != nil && time.Since(*lastHandshake) > 5*time.Minute {
		isConnected = false
	}

	user := getUserByPublicKey(pubkey)

	resp := map[string]interface{}{
		"publicKey":     pubkey,
		"userName":      user.Name,
		"userEmail":     user.Email,
		"department":    user.Department,
		"isConnected":   isConnected,
		"lastHandshake": lastHandshake,
		"lastSeen":      collectedAt,
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(resp); err != nil {
		log.Printf("JSON encoding error: %v", err)
	}
}

// handleTopPeers returns the top 10 peers by total traffic (RX + TX) for today.
func handleTopPeers(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	rows, err := db.Query(`
		SELECT 
			peer_public_key,
			SUM(rx_bytes + tx_bytes) as total_traffic
		FROM peer_stats
		WHERE DATE(collected_at) = CURDATE()
		GROUP BY peer_public_key
		ORDER BY total_traffic DESC
		LIMIT 10
	`)
	if err != nil {
		log.Printf("Top peers query error: %v", err)
		http.Error(w, "Database query failed", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	var top []TopPeer
	for rows.Next() {
		var pubkey string
		var traffic int64

		if err := rows.Scan(&pubkey, &traffic); err != nil {
			log.Printf("Scan error: %v", err)
			continue
		}

		user := getUserByPublicKey(pubkey)

		top = append(top, TopPeer{
			PublicKey:    pubkey,
			UserName:     user.Name,
			TotalTraffic: traffic,
		})
	}

	if err = rows.Err(); err != nil {
		log.Printf("Rows iteration error: %v", err)
		http.Error(w, "Data processing failed", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(top); err != nil {
		log.Printf("JSON encoding error: %v", err)
	}
}

// handleUsers returns the list of all users from users.yaml.
// This can be used by the frontend to populate dropdowns.
func handleUsers(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	userMapping.mu.RLock()
	defer userMapping.mu.RUnlock()

	// Convert map to slice
	var users []User
	for _, user := range userMapping.users {
		users = append(users, user)
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(users); err != nil {
		log.Printf("JSON encoding error: %v", err)
	}
}

// ============================================================================
// 13. STATIC FILE HANDLER
// ============================================================================

// handleStatic serves static files from the configured directory.
// It handles:
//   - /                 → serves index.html
//   - /style.css        → serves style.css
//   - /script.js        → serves script.js
//   - /static/*         → serves files from the static directory
func handleStatic(w http.ResponseWriter, r *http.Request) {
	// Get the requested path
	path := strings.TrimPrefix(r.URL.Path, "/")

	// If path is empty, serve index.html
	if path == "" {
		path = "index.html"
	}

	// Remove "static/" prefix if present (for backward compatibility)
	path = strings.TrimPrefix(path, "static/")

	// Construct the full file path
	fullPath := filepath.Join(staticDir, path)

	// Security: prevent directory traversal attacks
	if !strings.HasPrefix(filepath.Clean(fullPath), filepath.Clean(staticDir)) {
		log.Printf("Security: Directory traversal attempt: %s", path)
		http.NotFound(w, r)
		return
	}

	// Check if the file exists and is not a directory
	info, err := os.Stat(fullPath)
	if err != nil {
		if os.IsNotExist(err) {
			log.Printf("File not found: %s", fullPath)
			http.NotFound(w, r)
			return
		}
		log.Printf("Error accessing file %s: %v", fullPath, err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	// If it's a directory, try to serve index.html from it
	if info.IsDir() {
		indexPath := filepath.Join(fullPath, "index.html")
		if _, err := os.Stat(indexPath); err == nil {
			fullPath = indexPath
			info, _ = os.Stat(indexPath)
		} else {
			http.NotFound(w, r)
			return
		}
	}

	// Set content type based on file extension
	contentType := getContentType(path)
	w.Header().Set("Content-Type", contentType)

	// Enable caching for static assets (1 hour)
	if strings.HasSuffix(path, ".css") || strings.HasSuffix(path, ".js") {
		w.Header().Set("Cache-Control", "public, max-age=3600")
	}

	// Serve the file
	http.ServeFile(w, r, fullPath)
}

// getContentType returns the MIME type based on file extension.
func getContentType(path string) string {
	switch {
	case strings.HasSuffix(path, ".css"):
		return "text/css; charset=utf-8"
	case strings.HasSuffix(path, ".js"):
		return "application/javascript; charset=utf-8"
	case strings.HasSuffix(path, ".html"):
		return "text/html; charset=utf-8"
	case strings.HasSuffix(path, ".png"):
		return "image/png"
	case strings.HasSuffix(path, ".jpg"), strings.HasSuffix(path, ".jpeg"):
		return "image/jpeg"
	case strings.HasSuffix(path, ".svg"):
		return "image/svg+xml"
	case strings.HasSuffix(path, ".ico"):
		return "image/x-icon"
	case strings.HasSuffix(path, ".json"):
		return "application/json; charset=utf-8"
	default:
		return "application/octet-stream"
	}
}
