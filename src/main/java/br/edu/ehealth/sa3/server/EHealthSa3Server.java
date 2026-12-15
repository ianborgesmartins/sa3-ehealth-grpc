package br.edu.ehealth.sa3.server;

import br.edu.ehealth.sa3.audit.AuditTrailService;
import br.edu.ehealth.sa3.interceptor.AbacAuthorizationInterceptor;
import br.edu.ehealth.sa3.interceptor.JwtAuthServerInterceptor;
import br.edu.ehealth.sa3.repository.EHealthHospitalRepository;
import br.edu.ehealth.sa3.security.AbacPolicyEngine;
import br.edu.ehealth.sa3.security.JwtService;
import br.edu.ehealth.sa3.service.AuthServiceImpl;
import br.edu.ehealth.sa3.service.MedicalRecordServiceImpl;
import io.grpc.Server;
import io.grpc.ServerInterceptors;
import io.grpc.ServerServiceDefinition;
import io.grpc.netty.shaded.io.grpc.netty.GrpcSslContexts;
import io.grpc.netty.shaded.io.grpc.netty.NettyServerBuilder;
import io.grpc.netty.shaded.io.netty.handler.ssl.ClientAuth;
import io.grpc.netty.shaded.io.netty.handler.ssl.SslContext;
import io.grpc.netty.shaded.io.netty.handler.ssl.SslContextBuilder;
import io.grpc.protobuf.services.ProtoReflectionService;

import java.io.File;
import java.io.IOException;
import java.nio.file.Path;
import java.util.logging.Logger;

/**
 * Servidor gRPC principal da Arquitetura SA3 E-Health com canal protegido via TLS/mTLS.
 */
public class EHealthSa3Server {
    private static final Logger logger = Logger.getLogger(EHealthSa3Server.class.getName());

    private Server server;

    public void start() throws IOException {
        int port = Integer.parseInt(System.getenv().getOrDefault("GRPC_PORT", "8443"));
        String certsDir = System.getenv().getOrDefault("CERTS_DIR", "/app/certs");
        boolean mtlsEnabled = Boolean.parseBoolean(System.getenv().getOrDefault("MTLS_ENABLED", "true"));
        Path auditPath = Path.of(System.getenv().getOrDefault("AUDIT_FILE_PATH", "/app/data/audit_trail.jsonl"));

        EHealthHospitalRepository repository = new EHealthHospitalRepository();
        JwtService jwtService = new JwtService();
        AbacPolicyEngine policyEngine = new AbacPolicyEngine();
        AuditTrailService auditTrailService = new AuditTrailService(auditPath);

        JwtAuthServerInterceptor jwtInterceptor = new JwtAuthServerInterceptor(jwtService, auditTrailService);
        AbacAuthorizationInterceptor abacInterceptor =
                new AbacAuthorizationInterceptor(policyEngine, repository, auditTrailService);

        ServerServiceDefinition authServiceDef = ServerInterceptors.interceptForward(
                new AuthServiceImpl(repository, jwtService, auditTrailService),
                jwtInterceptor
        );

        ServerServiceDefinition medicalServiceDef = ServerInterceptors.interceptForward(
                new MedicalRecordServiceImpl(repository, auditTrailService),
                jwtInterceptor,
                abacInterceptor
        );

        SslContext sslContext = buildSslContext(certsDir, mtlsEnabled);

        server = NettyServerBuilder.forPort(port)
                .sslContext(sslContext)
                .addService(authServiceDef)
                .addService(medicalServiceDef)
                .addService(ProtoReflectionService.newInstance())
                .build()
                .start();

        logger.info(String.format(
                "Servidor SA3 E-Health gRPC iniciado na porta %d (TLS ativo, mTLS=%s, auditoria=%s).",
                port, mtlsEnabled, auditPath));

        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            logger.info("Encerrando servidor SA3 E-Health gRPC...");
            if (server != null) {
                server.shutdown();
            }
        }));
    }

    private static SslContext buildSslContext(String certsDir, boolean mtlsEnabled) throws IOException {
        File serverCert = new File(certsDir, "server.crt");
        File serverKey = new File(certsDir, "server.key");
        File caCert = new File(certsDir, "ca.crt");

        SslContextBuilder builder = GrpcSslContexts.forServer(serverCert, serverKey);
        if (mtlsEnabled) {
            builder.trustManager(caCert);
            builder.clientAuth(ClientAuth.REQUIRE);
        }
        return builder.build();
    }

    public void blockUntilShutdown() throws InterruptedException {
        if (server != null) {
            server.awaitTermination();
        }
    }

    public static void main(String[] args) throws IOException, InterruptedException {
        EHealthSa3Server server = new EHealthSa3Server();
        server.start();
        server.blockUntilShutdown();
    }
}
