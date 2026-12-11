package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"time"

	observerpb "github.com/cilium/cilium/api/v1/observer"
	hubblev1 "github.com/cilium/cilium/pkg/hubble/api/v1"
	"github.com/grpc-ecosystem/go-grpc-middleware/v2/interceptors/logging"
	goldmanepb "github.com/hown3d/goldmane-hubble-bridge/goldmane/gen/proto"
	"github.com/spf13/pflag"
	"google.golang.org/grpc"

	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/health"
	healthgrpc "google.golang.org/grpc/health/grpc_health_v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"
)

// InterceptorLogger adapts slog logger to interceptor logger.
// This code is simple enough to be copied and not imported.
func InterceptorLogger(l *slog.Logger) logging.Logger {
	return logging.LoggerFunc(func(ctx context.Context, lvl logging.Level, msg string, fields ...any) {
		l.Log(ctx, slog.Level(lvl), msg, fields...)
	})
}

var (
	goldmaneURL          = pflag.String("goldmane-target", "goldmane:7443", "grpc target where goldmane is listening")
	goldmaneTLSKeyFile   = pflag.String("goldmane-tls-key-file", "", "grpc target where goldmane is listening")
	goldmaneTLSCaCrtFile = pflag.String("goldmane-tls-ca-crt-file", "", "grpc target where goldmane is listening")
	goldmaneTLSCrtFile   = pflag.String("goldmane-tls-crt-file", "", "grpc target where goldmane is listening")
	skipVerify           = pflag.Bool("tls-skip-verify", false, "skip verification of goldmane server certificate")
	calicoNamespace      = pflag.String("calico-namespace", "calico-system", "namespace where calico is running in")
	logLevel             slog.LevelVar
	configOverrides      = &clientcmd.ConfigOverrides{}

	defaultTimeout = time.Minute * 1
)

func init() {
	defaultLogLevel := slog.LevelVar{}
	defaultLogLevel.Set(slog.LevelInfo)

	pflag.TextVar(&logLevel, "log-level", &defaultLogLevel, "log level")
	clientcmd.BindOverrideFlags(configOverrides, pflag.CommandLine, clientcmd.RecommendedConfigOverrideFlags(""))
}

func main() {
	pflag.Parse()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, os.Kill)
	defer stop()
	if err := run(ctx); err != nil {
		slog.Error(err.Error())
		os.Exit(1)
	}
}

func run(ctx context.Context) error {
	slog.SetLogLoggerLevel(logLevel.Level())
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{
		Level: logLevel.Level(),
	}))

	logEvents := []logging.LoggableEvent{
		logging.StartCall, logging.FinishCall,
	}
	if logLevel.Level() == slog.LevelDebug {
		logEvents = append(logEvents, []logging.LoggableEvent{logging.PayloadSent, logging.PayloadReceived}...)
	}
	opts := []logging.Option{
		logging.WithLogOnEvents(logEvents...),
	}
	s := grpc.NewServer(grpc.ChainUnaryInterceptor(
		logging.UnaryServerInterceptor(InterceptorLogger(logger), opts...),
	),
		grpc.ChainStreamInterceptor(
			logging.StreamServerInterceptor(InterceptorLogger(logger), opts...),
		))

	kubeClient, err := newKubeClient()
	if err != nil {
		return fmt.Errorf("creating kube client: %w", err)
	}

	creds := insecure.NewCredentials()
	if goldmaneTLSCrtFile != nil {
		clientcreds, err := ClientCredentials(*goldmaneTLSCrtFile, *goldmaneTLSKeyFile, *goldmaneTLSCaCrtFile, *skipVerify)
		if err != nil {
			return err
		}
		creds = clientcreds
	}
	clientConn, err := grpc.NewClient(*goldmaneURL,
		grpc.WithTransportCredentials(creds),
	)
	if err != nil {
		return fmt.Errorf("creating goldmane client: %w", err)
	}
	bs := &bridgeServer{
		kubeClient:     kubeClient,
		kubeNamespace:  *calicoNamespace,
		goldmaneClient: goldmanepb.NewFlowsClient(clientConn),
	}
	observerpb.RegisterObserverServer(s, bs)
	healthcheck := health.NewServer()
	// expected by hubble cli
	healthcheck.SetServingStatus(hubblev1.ObserverServiceName, healthgrpc.HealthCheckResponse_SERVING)
	healthgrpc.RegisterHealthServer(s, healthcheck)

	lis, err := net.Listen("tcp", ":4245")
	if err != nil {
		return fmt.Errorf("listening: %w", err)
	}
	go func() {
		slog.Info("serving grpc", "addr", lis.Addr())
		if err := s.Serve(lis); err != nil {
			slog.Info("error serving", "error", err)
		}
	}()
	<-ctx.Done()
	return nil
}

func newKubeClient() (*kubernetes.Clientset, error) {
	loadingRules := clientcmd.NewDefaultClientConfigLoadingRules()
	kubeConfig := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(loadingRules, configOverrides)
	config, err := kubeConfig.ClientConfig()
	if err != nil {
		return nil, err
	}
	return kubernetes.NewForConfig(config)
}

// ClientCredentials returns the transport credentials for a Goldmane gRPC client, configured to
// authenticate with mTLS using the provided client certificate, key, and CA certificate.
func ClientCredentials(cert, key, ca string, skipVerify bool) (credentials.TransportCredentials, error) {
	tlsCfg, err := tlsConfig(cert, key, ca, skipVerify)
	if err != nil {
		return nil, err
	}
	creds := credentials.NewTLS(tlsCfg)
	return creds, nil
}

func tlsConfig(cert, key, caFile string, skipVerify bool) (*tls.Config, error) {
	// Load client cert.
	slog.With(
		"cert", cert,
		"key", key,
	).Debug("Loading client cert and key")
	certificate, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		return nil, fmt.Errorf("failed to load keypair: %s", err)
	}

	// Load CA cert.
	slog.With("ca", caFile).Debug("Loading CA cert")
	caCert, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("failed to load CA: %s", err)
	}
	caCertPool, err := x509.SystemCertPool()
	if err != nil {
		return nil, err
	}
	caCertPool.AppendCertsFromPEM(caCert)

	// Create TLS config.
	return &tls.Config{
		Certificates:       []tls.Certificate{certificate},
		RootCAs:            caCertPool,
		InsecureSkipVerify: skipVerify,
	}, nil
}
