// Command audit is the gRPC API of the audit service: services record events, administrators, workspace owners and users
// read them, administrators configure the retention, export and alert.
package main

import (
	"context"
	"github.com/huponx/audit/internal/blob"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/huponx/audit/internal/appconfig"
	"github.com/huponx/audit/internal/service"
	"github.com/huponx/audit/internal/store"
	"github.com/huponx/gocommon/config"
	"github.com/huponx/gocommon/grpcclient"
	"github.com/huponx/gocommon/grpcserver"
	"github.com/huponx/gocommon/jwtx"
	"github.com/huponx/gocommon/logging"
	gometrics "github.com/huponx/gocommon/metrics"
	"github.com/huponx/gocommon/permsync"
	"github.com/huponx/gocommon/tlsconfig"
	"github.com/huponx/gocommon/tokenexchange"
	"github.com/huponx/gocommon/workspaceclient"
	auditv1 "github.com/huponx/protogen/go/audit/v1"
	identityv1 "github.com/huponx/protogen/go/identity/v1"
	"go.uber.org/zap"
	"google.golang.org/grpc"
)

func main() {
	cfg := config.MustLoad[appconfig.Audit]()
	if err := cfg.Validate(); err != nil {
		panic(err)
	}
	log, err := logging.New(logging.Config{Level: cfg.Level, Encoding: cfg.Encoding, Service: serviceName(cfg.Service), Env: cfg.Env})
	if err != nil {
		panic(err)
	}
	defer logging.Sync(log)

	reg := gometrics.NewRegistry()
	rpc := gometrics.NewRPC(reg)
	defer gometrics.Serve(cfg.MetricsAddr, reg, log)()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	st, err := store.New(ctx, cfg.Postgres.URL(), []byte(cfg.PseudonymKey))
	if err != nil {
		log.Fatal("postgres", zap.Error(err))
	}
	st.SetPreviousKeys(cfg.PreviousKeys()...)
	defer st.Close()
	files, err := blob.New(ctx, cfg.Config, st)
	if err != nil {
		log.Fatal("export storage", zap.Error(err))
	}
	log.Info("export files are kept in", zap.String("storage", cfg.Storage))

	// the JWTs identity issues for this service (aud audit), exchanged by gatekeeper
	jwksClient, err := tlsconfig.HTTPClientForURL(cfg.JWKSURL, cfg.ClientTLS(), 5*time.Second)
	if err != nil {
		log.Fatal("jwks tls", zap.Error(err))
	}
	keys, err := jwtx.NewRemoteKeySet(jwtx.RemoteKeySetConfig{URL: cfg.JWKSURL, HTTPClient: jwksClient})
	if err != nil {
		log.Fatal("jwks", zap.Error(err))
	}
	verifier, err := jwtx.NewVerifier(jwtx.VerifierConfig{Issuer: cfg.Issuer, Audience: cfg.AuthAudience, Keys: keys})
	if err != nil {
		log.Fatal("jwt verifier", zap.Error(err))
	}

	var (
		members   workspaceclient.Requirer
		registrar permsync.Registrar
	)
	if cfg.WorkspaceAddr != "" || cfg.IdentityAddr != "" {
		tokenClient, err := tlsconfig.HTTPClientForURL(cfg.TokenURL, cfg.ClientTLS(), 5*time.Second)
		if err != nil {
			log.Fatal("token endpoint tls", zap.Error(err))
		}
		exch, err := tokenexchange.New(tokenexchange.Config{TokenURL: cfg.TokenURL, ClientID: cfg.ClientID, ClientSecret: cfg.ClientSecret, HTTPClient: tokenClient})
		if err != nil {
			log.Fatal("token exchange", zap.Error(err))
		}
		if cfg.WorkspaceAddr != "" {
			// the workspace service, called on behalf of the user of the request
			conn, err := grpcclient.Dial(ctx, cfg.WorkspaceAddr, append(clientTLS(cfg, cfg.WorkspaceInsecure),
				grpcclient.WithLogger(log), grpcclient.WithMetrics(rpc), grpcclient.WithInsecure(cfg.WorkspaceInsecure),
				grpcclient.WithTokenExchange(exch, cfg.WorkspaceAudience))...)
			if err != nil {
				log.Fatal("workspace client", zap.Error(err))
			}
			defer conn.Close()
			members = workspaceclient.New(conn, workspaceclient.WithTTL(time.Minute))
		}
		if cfg.IdentityAddr != "" {
			conn, err := grpcclient.Dial(ctx, cfg.IdentityAddr, append(clientTLS(cfg, cfg.IdentityInsecure),
				grpcclient.WithLogger(log), grpcclient.WithMetrics(rpc), grpcclient.WithInsecure(cfg.IdentityInsecure),
				grpcclient.WithServiceToken(exch, cfg.IdentityAudience))...)
			if err != nil {
				log.Fatal("identity client", zap.Error(err))
			}
			defer conn.Close()
			registrar = identityv1.NewIdentityServiceClient(conn)
		}
	}
	if members == nil {
		log.Warn("AUDIT_WORKSPACE_ADDR is not set: the audit log of a workspace is not available to its owners")
	}

	grpcOpts := []grpcserver.Option{
		grpcserver.WithLogger(log),
		grpcserver.WithMetrics(rpc),
		grpcserver.WithReflection(cfg.IsLocal()),
		grpcserver.WithJWTAuth(verifier),
		grpcserver.WithMethodPermissions(service.Permissions),
		grpcserver.WithMaxMsgSize(4<<20, 4<<20),
	}
	if t := cfg.ServerTLS(); t.Enabled() {
		tc, err := tlsconfig.Server(t)
		if err != nil {
			log.Fatal("grpc tls", zap.Error(err))
		}
		grpcOpts = append(grpcOpts, grpcserver.WithTLS(tc))
		log.Info("grpc serves TLS", zap.String("cert", t.CertFile))
	}
	srv := grpcserver.New(grpcOpts...)
	svc := service.New(st, files, service.Config{
		MinDays: cfg.MinDays, MaxDays: cfg.MaxDays, MaxBatch: cfg.MaxBatch, MaxFuture: cfg.MaxFuture, RatePerSecond: cfg.RatePerSecond, Burst: cfg.Burst,
		ExportMaxRows: cfg.ExportMaxRows, PDFMaxRows: cfg.PDFMaxRows, ExportMaxRange: cfg.ExportMaxRange, ExportTTL: cfg.ExportTTL,
	}, members, log)
	auditv1.RegisterAuditServiceServer(srv.GRPC, svc)

	lis, err := net.Listen("tcp", cfg.Addr())
	if err != nil {
		log.Fatal("listen", zap.Error(err), zap.String("addr", cfg.Addr()))
	}

	// the permissions of the admin screens (permissions.proto) go to identity before audit is ready
	if registrar != nil {
		if err := permsync.RegisterWithRetry(ctx, log, registrar, "audit", cfg.PermissionsSyncTimeout, auditv1.File_audit_v1_permissions_proto); err != nil && ctx.Err() == nil {
			log.Fatal("permission sync", zap.Error(err))
		}
	} else {
		log.Warn("AUDIT_IDENTITY_ADDR is not set: the permissions of audit are not registered with identity (administrators cannot grant them)")
	}

	errCh := make(chan error, 1)
	go func() {
		log.Info("audit grpc listening", zap.String("addr", cfg.Addr()))
		errCh <- srv.GRPC.Serve(lis)
	}()

	select {
	case <-ctx.Done():
	case err := <-errCh:
		if err != nil && err != grpc.ErrServerStopped {
			log.Fatal("grpc serve", zap.Error(err))
		}
	}
	shutCtx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
	defer cancel()
	srv.Stop(shutCtx)
}

func serviceName(name string) string {
	if name == "" || name == "app" {
		return "audit"
	}
	return name
}

// clientTLS is the TLS option of a dial, none while its INSECURE setting is true.
func clientTLS(cfg appconfig.Audit, insecure bool) []grpcclient.Option {
	if insecure {
		return nil
	}
	return []grpcclient.Option{grpcclient.WithTLSFiles(cfg.ClientTLS())}
}
