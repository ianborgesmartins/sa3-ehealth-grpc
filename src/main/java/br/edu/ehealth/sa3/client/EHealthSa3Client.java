package br.edu.ehealth.sa3.client;

import br.edu.ehealth.sa3.proto.AuditLogEntry;
import br.edu.ehealth.sa3.proto.AuditQueryRequest;
import br.edu.ehealth.sa3.proto.AuthRequest;
import br.edu.ehealth.sa3.proto.AuthResponse;
import br.edu.ehealth.sa3.proto.AuthServiceGrpc;
import br.edu.ehealth.sa3.proto.GetRecordRequest;
import br.edu.ehealth.sa3.proto.MedicalRecordResponse;
import br.edu.ehealth.sa3.proto.MedicalRecordServiceGrpc;
import br.edu.ehealth.sa3.proto.UpdateRecordRequest;
import br.edu.ehealth.sa3.proto.UpdateRecordResponse;
import io.grpc.ManagedChannel;
import io.grpc.StatusRuntimeException;
import io.grpc.netty.shaded.io.grpc.netty.GrpcSslContexts;
import io.grpc.netty.shaded.io.grpc.netty.NettyChannelBuilder;
import io.grpc.netty.shaded.io.netty.handler.ssl.SslContext;
import io.grpc.netty.shaded.io.netty.handler.ssl.SslContextBuilder;

import javax.net.ssl.SSLException;
import java.io.File;
import java.util.Iterator;
import java.util.concurrent.TimeUnit;

/**
 * Cliente demonstrativo da arquitetura SA3 E-Health sobre TLS/mTLS.
 * Executa 6 cenários de teste automatizados cobrindo autenticação JWT, regras ABAC
 * (vínculo médico/paciente, horário de plantão, granularidade de enfermagem)
 * e streaming em tempo real da trilha de auditoria imutável.
 */
public class EHealthSa3Client {

    public static void main(String[] args) throws SSLException, InterruptedException {
        String host = System.getenv().getOrDefault("GRPC_HOST", "localhost");
        int port = Integer.parseInt(System.getenv().getOrDefault("GRPC_PORT", "8443"));
        String certsDir = System.getenv().getOrDefault("CERTS_DIR", "/app/certs");
        boolean mtlsEnabled = Boolean.parseBoolean(System.getenv().getOrDefault("MTLS_ENABLED", "true"));

        SslContext sslContext = buildClientSslContext(certsDir, mtlsEnabled);
        ManagedChannel channel = NettyChannelBuilder.forAddress(host, port)
                .sslContext(sslContext)
                .build();

        try {
            AuthServiceGrpc.AuthServiceBlockingStub authStub = AuthServiceGrpc.newBlockingStub(channel);
            MedicalRecordServiceGrpc.MedicalRecordServiceBlockingStub recordStub =
                    MedicalRecordServiceGrpc.newBlockingStub(channel);

            System.out.println("=================================================================");
            System.out.println("  DEMONSTRAÇÃO SA3 DISTRIBUÍDA COM gRPC + mTLS + JWT + ABAC");
            System.out.println("=================================================================");

            // Cenário 1: Tentativa sem token JWT
            System.out.println("\n[CENÁRIO 1] Chamada sem token JWT (esperado: UNAUTHENTICATED)");
            try {
                recordStub.getRecord(GetRecordRequest.newBuilder().setPatientId("PAC-101").build());
            } catch (StatusRuntimeException e) {
                System.out.println("  -> Bloqueado corretamente: " + e.getStatus());
            }

            // Cenário 2: Médico em plantão acessando seu próprio paciente (PAC-101)
            System.out.println("\n[CENÁRIO 2] Login Dr. Carlos (MEDICO, plantão 08h-20h) e leitura/atualização do PAC-101");
            AuthResponse carlosAuth = authenticate(authStub, "dr.carlos", "senha123", "terminal-cardio-01");
            JwtClientCallCredentials carlosCreds = new JwtClientCallCredentials(carlosAuth.getJwtToken(), "terminal-cardio-01");
            MedicalRecordResponse pac101 = recordStub.withCallCredentials(carlosCreds)
                    .getRecord(GetRecordRequest.newBuilder().setPatientId("PAC-101").build());
            System.out.println("  -> Leitura OK: Paciente=" + pac101.getPatientName() + " | Diagnóstico=" + pac101.getDiagnosis());

            UpdateRecordResponse updated = recordStub.withCallCredentials(carlosCreds)
                    .updateRecord(UpdateRecordRequest.newBuilder()
                            .setPatientId("PAC-101")
                            .setPrescription("Losartana 50mg 1x/dia + Hidroclorotiazida 25mg")
                            .build());
            System.out.println("  -> Atualização clínica OK: " + updated.getMessage());

            // Cenário 3: Médico tentando acessar paciente sem vínculo assistencial (PAC-202)
            System.out.println("\n[CENÁRIO 3] Dr. Carlos tentando acessar PAC-202 (sem vínculo - esperado: PERMISSION_DENIED)");
            try {
                recordStub.withCallCredentials(carlosCreds)
                        .getRecord(GetRecordRequest.newBuilder().setPatientId("PAC-202").build());
            } catch (StatusRuntimeException e) {
                System.out.println("  -> Bloqueado pelo ABAC: " + e.getStatus());
            }

            // Cenário 4: Médico tentando acesso fora da janela de plantão (Dr. Silva: 20h-06h, simulação 14h)
            System.out.println("\n[CENÁRIO 4] Dr. Silva (plantão noturno 20h-06h) tentando acesso no horário diurno");
            AuthResponse silvaAuth = authenticate(authStub, "dr.silva", "senha123", "terminal-uti-02");
            JwtClientCallCredentials silvaCreds = new JwtClientCallCredentials(silvaAuth.getJwtToken(), "terminal-uti-02");
            try {
                recordStub.withCallCredentials(silvaCreds)
                        .getRecord(GetRecordRequest.newBuilder().setPatientId("PAC-202").build());
            } catch (StatusRuntimeException e) {
                System.out.println("  -> Bloqueado pelo ABAC temporal: " + e.getStatus());
            }

            // Cenário 5: Enfermeira lendo PAC-101 (OK), atualizando sinais vitais (OK) e tentando alterar prescrição (NEGADO)
            System.out.println("\n[CENÁRIO 5] Enf. Ana: leitura + sinais vitais (OK) vs prescrição médica (NEGADO)");
            AuthResponse anaAuth = authenticate(authStub, "enf.ana", "senha123", "posto-enfermagem-03");
            JwtClientCallCredentials anaCreds = new JwtClientCallCredentials(anaAuth.getJwtToken(), "posto-enfermagem-03");

            UpdateRecordResponse vitalsOk = recordStub.withCallCredentials(anaCreds)
                    .updateRecord(UpdateRecordRequest.newBuilder()
                            .setPatientId("PAC-101")
                            .setVitalSigns("PA 118/76 mmHg, FC 70 bpm, Tax 36.5C")
                            .build());
            System.out.println("  -> Registro de sinais vitais OK: " + vitalsOk.getUpdatedRecord().getVitalSigns());

            try {
                recordStub.withCallCredentials(anaCreds)
                        .updateRecord(UpdateRecordRequest.newBuilder()
                                .setPatientId("PAC-101")
                                .setPrescription("Alteração não autorizada")
                                .build());
            } catch (StatusRuntimeException e) {
                System.out.println("  -> Prescrição bloqueada pelo ABAC: " + e.getStatus());
            }

            // Cenário 6: Auditora consultando a trilha imutável via Server-Side Streaming
            System.out.println("\n[CENÁRIO 6] Auditora Marina recebendo Stream da Trilha de Auditoria Imutável:");
            AuthResponse marinaAuth = authenticate(authStub, "aud.marina", "senha123", "auditoria-lgpd-01");
            JwtClientCallCredentials marinaCreds = new JwtClientCallCredentials(marinaAuth.getJwtToken(), "auditoria-lgpd-01");

            Iterator<AuditLogEntry> stream = recordStub.withCallCredentials(marinaCreds)
                    .streamAuditLogs(AuditQueryRequest.newBuilder().setVerifyHashChain(true).build());

            while (stream.hasNext()) {
                AuditLogEntry entry = stream.next();
                System.out.printf("  #%02d [L=%02d | %s] user=%-10s role=%-10s op=%-32s res=%-11s outcome=%-11s hash=%s... chainOk=%s%n",
                        entry.getSequenceNumber(),
                        entry.getLogicalTimestamp(),
                        entry.getPhysicalTimestamp(),
                        entry.getUserId(),
                        entry.getRole(),
                        entry.getOperation(),
                        entry.getResourceId(),
                        entry.getOutcome(),
                        entry.getRecordHash().substring(0, 12),
                        entry.getChainVerified());
            }

            System.out.println("\n=================================================================");
            System.out.println("  TODOS OS CENÁRIOS SA3 EXECUTADOS COM SUCESSO!");
            System.out.println("=================================================================");
        } finally {
            channel.shutdownNow().awaitTermination(5, TimeUnit.SECONDS);
        }
    }

    private static AuthResponse authenticate(
            AuthServiceGrpc.AuthServiceBlockingStub stub,
            String id,
            String password,
            String nodeId) {
        return stub.withCallCredentials(new JwtClientCallCredentials(null, nodeId))
                .authenticate(AuthRequest.newBuilder()
                        .setProfessionalId(id)
                        .setPassword(password)
                        .build());
    }

    private static SslContext buildClientSslContext(String certsDir, boolean mtlsEnabled) throws SSLException {
        File caCert = new File(certsDir, "ca.crt");
        SslContextBuilder builder = GrpcSslContexts.forClient().trustManager(caCert);
        if (mtlsEnabled) {
            builder.keyManager(new File(certsDir, "client.crt"), new File(certsDir, "client.key"));
        }
        return builder.build();
    }
}
