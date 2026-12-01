package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"gopkg.in/yaml.v3"

	"vless-sw/config"
	"vless-sw/front"
)

type managementOptions struct {
	configPath   string
	addUser      string
	deleteUser   string
	listUsers    bool
	clientConfig string
	share        string
	userRate     string
	publicServer string
}

func main() {
	path := flag.String("config", "server.yaml", "path to server YAML configuration")
	check := flag.Bool("check", false, "validate configuration and exit")
	addUser := flag.String("add-user", "", "add UUID offline, or 'generate' for a random UUID")
	deleteUser := flag.String("del-user", "", "delete UUID offline")
	listUsers := flag.Bool("list-users", false, "list configured users and exit")
	clientConfig := flag.String("client-config", "", "generate client YAML for UUID")
	share := flag.String("share", "", "generate a share link for UUID")
	userRate := flag.String("rate", "", "bit rate for -add-user, for example 30mbps")
	publicServer := flag.String("public-server", "", "public host:port for generated client configs")
	flag.Parse()

	management := managementOptions{
		configPath: *path, addUser: *addUser, deleteUser: *deleteUser,
		listUsers: *listUsers, clientConfig: *clientConfig, share: *share,
		userRate: *userRate, publicServer: *publicServer,
	}
	handled, err := runManagement(management)
	if err != nil {
		fmt.Fprintln(os.Stderr, "user management:", err)
		os.Exit(1)
	}
	if handled {
		return
	}

	cfg, err := config.LoadServer(*path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "configuration error:", err)
		os.Exit(1)
	}
	fmt.Printf("configuration valid: listen=%s users=%d certificates=%d\n", cfg.Listen, len(cfg.Users), len(cfg.Certs))
	if *check {
		return
	}
	server, err := front.New(cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, "server setup:", err)
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	fmt.Printf("HTTPS/SW listening on %s TCP and UDP\n", cfg.Listen)
	results := make(chan error, 2)
	go func() { results <- server.ListenAndServe(ctx) }()
	go func() { results <- server.ListenAndServeQUIC(ctx) }()
	if err := <-results; err != nil {
		stop()
		fmt.Fprintln(os.Stderr, "server:", err)
		os.Exit(1)
	}
	stop()
}

func runManagement(options managementOptions) (bool, error) {
	operations := 0
	for _, selected := range []string{options.addUser, options.deleteUser, options.clientConfig, options.share} {
		if selected != "" {
			operations++
		}
	}
	if options.listUsers {
		operations++
	}
	if operations == 0 {
		if options.userRate != "" || options.publicServer != "" {
			return true, errors.New("-rate and -public-server require a management operation")
		}
		return false, nil
	}
	if operations != 1 {
		return true, errors.New("select exactly one user-management operation")
	}
	cfg, err := config.LoadServerForEdit(options.configPath)
	if err != nil {
		return true, err
	}
	switch {
	case options.listUsers:
		for _, user := range cfg.Users {
			if user.Rate == "" {
				fmt.Println(user.UUID)
			} else {
				fmt.Printf("%s %s\n", user.UUID, user.Rate)
			}
		}
		return true, nil
	case options.addUser != "":
		uuid := options.addUser
		if strings.EqualFold(uuid, "generate") {
			uuid, err = config.GenerateUUID()
			if err != nil {
				return true, err
			}
		}
		if err := cfg.AddUser(uuid, options.userRate); err != nil {
			return true, err
		}
		if err := config.SaveServer(options.configPath, cfg); err != nil {
			return true, err
		}
		fmt.Println(strings.ToLower(uuid))
		return true, nil
	case options.deleteUser != "":
		if err := cfg.DeleteUser(options.deleteUser); err != nil {
			return true, err
		}
		return true, config.SaveServer(options.configPath, cfg)
	}
	address, err := publicAddress(cfg.Listen, options.publicServer)
	if err != nil {
		return true, err
	}
	uuid := options.clientConfig
	if options.share != "" {
		uuid = options.share
	}
	client, err := cfg.ClientForUser(uuid, address)
	if err != nil {
		return true, err
	}
	if options.share != "" {
		link, err := config.EncodeShareLink(client)
		if err != nil {
			return true, err
		}
		fmt.Println(link)
		return true, nil
	}
	data, err := yaml.Marshal(client)
	if err != nil {
		return true, err
	}
	_, err = os.Stdout.Write(data)
	return true, err
}

func publicAddress(listen, override string) (string, error) {
	if override != "" {
		return override, nil
	}
	host, _, err := net.SplitHostPort(listen)
	ip := net.ParseIP(host)
	if err == nil && host != "" && (ip == nil || !ip.IsUnspecified()) {
		return listen, nil
	}
	return "", errors.New("-public-server is required when listen is not a public address")
}
