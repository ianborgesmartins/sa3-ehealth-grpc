package br.edu.ehealth.sa3;

import br.edu.ehealth.sa3.audit.AuditTrailService;
import br.edu.ehealth.sa3.client.JwtClientCallCredentials;
import br.edu.ehealth.sa3.interceptor.AbacAuthorizationInterceptor;
import br.edu.ehealth.sa3.interceptor.JwtAuthServerInterceptor;
import br.edu.ehealth.sa3.model.MedicalRecord;
import br.edu.ehealth.sa3.model.ProfessionalProfile;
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
import br.edu.ehealth.sa3.repository.EHealthHospitalRepository;
import br.edu.ehealth.sa3.security.AbacPolicyEngine;
import br.edu.ehealth.sa3.security.AbacPolicyEngine.Action;
import br.edu.ehealth.sa3.security.AbacPolicyEngine.Decision;
import br.edu.ehealth.sa3.security.JwtService;
import br.edu.ehealth.sa3.security.PrincipalContext;
import br.edu.ehealth.sa3.service.AuthServiceImpl;
import br.edu.ehealth.sa3.service.MedicalRecordServiceImpl;
import io.grpc.ManagedChannel;
import io.grpc.Server;
import io.grpc.ServerInterceptors;
import io.grpc.Status;
import io.grpc.StatusRuntimeException;
import io.grpc.netty.shaded.io.grpc.netty.GrpcSslContexts;
import io.grpc.netty.shaded.io.grpc.netty.NettyChannelBuilder;
import io.grpc.netty.shaded.io.grpc.netty.NettyServerBuilder;
import io.jsonwebtoken.JwtException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Iterator;
import java.util.List;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Testes unitários dos três pilares SA3: Autenticação JWT, Autorização ABAC e Auditoria Imutável.
 */
class Sa3SecurityTest {

    @Test
    void shouldGenerateAndValidateJwtToken() {
        EHealthHospitalRepository repo = new EHealthHospitalRepository();
        JwtService jwtService = new JwtService();
        ProfessionalProfile carlos = repo.findProfessional("dr.carlos").orElseThrow();

        JwtService.IssuedToken issued = jwtService.generateToken(carlos);
        PrincipalContext extracted = jwtService.validateAndExtract(issued.token(), "127.0.0.1", "node-test");

        assertEquals("dr.carlos", extracted.professionalId());
        assertEquals("MEDICO", extracted.role());
        assertEquals("CARDIOLOGIA", extracted.department());
        assertTrue(extracted.assignedPatients().contains("PAC-101"));
    }

    @Test
    void shouldRejectTamperedJwtToken() {
        EHealthHospitalRepository repo = new EHealthHospitalRepository();
        JwtService jwtService = new JwtService();
        ProfessionalProfile carlos = repo.findProfessional("dr.carlos").orElseThrow();

        String token = jwtService.generateToken(carlos).token();
        String tampered = token.substring(0, token.length() - 4) + "XXXX";

        assertThrows(JwtException.class,
                () -> jwtService.validateAndExtract(tampered, "127.0.0.1", "node-test"));
    }

    @Test
    void shouldEnforceAbacShiftAndAssignmentRules() {
        EHealthHospitalRepository repo = new EHealthHospitalRepository();
        JwtService jwtService = new JwtService();
        AbacPolicyEngine engine = new AbacPolicyEngine();

        MedicalRecord pac101 = repo.findRecord("PAC-101").orElseThrow();
        MedicalRecord pac202 = repo.findRecord("PAC-202").orElseThrow();

        PrincipalContext carlos = jwtService.validateAndExtract(
                jwtService.generateToken(repo.findProfessional("dr.carlos").orElseThrow()).token(),
                "10.0.0.5", "cardio-01");

        // Médico autorizado no horário de plantão (14h) para seu paciente
        Decision allowInShift = engine.evaluate(carlos, pac101, Action.WRITE_CLINICAL_RECORD, 14);
        assertTrue(allowInShift.permitted());

        // Médico negado fora do horário de plantão (22h)
        Decision denyOutShift = engine.evaluate(carlos, pac101, Action.READ_RECORD, 22);
        assertFalse(denyOutShift.permitted());

        // Médico negado para paciente sem vínculo
        Decision denyWrongPatient = engine.evaluate(carlos, pac202, Action.READ_RECORD, 14);
        assertFalse(denyWrongPatient.permitted());
    }

    @Test
    void shouldRestrictNurseAndAuditorPermissionsGranularly() {
        EHealthHospitalRepository repo = new EHealthHospitalRepository();
        JwtService jwtService = new JwtService();
        AbacPolicyEngine engine = new AbacPolicyEngine();
        MedicalRecord pac101 = repo.findRecord("PAC-101").orElseThrow();

        PrincipalContext ana = jwtService.validateAndExtract(
                jwtService.generateToken(repo.findProfessional("enf.ana").orElseThrow()).token(),
                "10.0.0.6", "enf-01");
        assertTrue(engine.evaluate(ana, pac101, Action.WRITE_VITAL_SIGNS, 10).permitted());
        assertFalse(engine.evaluate(ana, pac101, Action.WRITE_CLINICAL_RECORD, 10).permitted());
        assertFalse(engine.evaluate(ana, null, Action.STREAM_AUDIT_LOGS, 10).permitted());

        PrincipalContext marina = jwtService.validateAndExtract(
                jwtService.generateToken(repo.findProfessional("aud.marina").orElseThrow()).token(),
                "10.0.0.7", "audit-01");
        assertTrue(engine.evaluate(marina, null, Action.STREAM_AUDIT_LOGS, 10).permitted());
        assertFalse(engine.evaluate(marina, pac101, Action.WRITE_CLINICAL_RECORD, 10).permitted());
    }

    @Test
    void shouldDetectTamperingInAuditHashChain(@TempDir Path tempDir) throws IOException {
        Path auditFile = tempDir.resolve("audit.jsonl");
        AuditTrailService auditService = new AuditTrailService(auditFile);

        auditService.recordEvent("dr.carlos", "MEDICO", "GetRecord", "PAC-101", "10.0.0.5", "node1", "SUCCESS", "OK");
        auditService.recordEvent("enf.ana", "ENFERMEIRO", "UpdateRecord", "PAC-101", "10.0.0.6", "node2", "DENIED_ABAC", "Bloqueado");

        assertTrue(auditService.verifyHashChainIntegrity());

        // Simula adulteração direta no arquivo de auditoria
        String original = Files.readString(auditFile);
        String tampered = original.replace("DENIED_ABAC", "SUCCESS");
        Files.writeString(auditFile, tampered);

        AuditTrailService reloaded = new AuditTrailService(auditFile);
        assertFalse(reloaded.verifyHashChainIntegrity(), "Adulteração na trilha de auditoria deve ser detectada.");
    }

    @Test
    void shouldExecuteFullGrpcPipelineOverTlsWithInterceptorsAndAuditStreaming(@TempDir Path tempDir)
            throws Exception {
        // Gera certificado TLS temporário via keytool do JDK e exporta para PEM (PKCS#8)
        Path keystorePath = tempDir.resolve("test-keystore.p12");
        String keytoolExe = Path.of(System.getProperty("java.home"), "bin", "keytool").toString();
        Process proc = new ProcessBuilder(
                keytoolExe, "-genkeypair",
                "-alias", "sa3test",
                "-keyalg", "RSA", "-keysize", "2048",
                "-storetype", "PKCS12",
                "-keystore", keystorePath.toString(),
                "-storepass", "changeit",
                "-dname", "CN=localhost, O=EHealthTest",
                "-ext", "SAN=dns:localhost,ip:127.0.0.1",
                "-validity", "1"
        ).redirectErrorStream(true).start();
        assertEquals(0, proc.waitFor(), "keytool deve gerar keystore com sucesso.");

        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (FileInputStream fis = new FileInputStream(keystorePath.toFile())) {
            ks.load(fis, "changeit".toCharArray());
        }
        Certificate cert = ks.getCertificate("sa3test");
        PrivateKey privateKey = (PrivateKey) ks.getKey("sa3test", "changeit".toCharArray());

        Base64.Encoder mimeEncoder = Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII));
        File certFile = tempDir.resolve("server.crt").toFile();
        File keyFile = tempDir.resolve("server.key").toFile();
        Files.writeString(certFile.toPath(),
                "-----BEGIN CERTIFICATE-----\n" + mimeEncoder.encodeToString(cert.getEncoded()) + "\n-----END CERTIFICATE-----\n");
        Files.writeString(keyFile.toPath(),
                "-----BEGIN PRIVATE KEY-----\n" + mimeEncoder.encodeToString(privateKey.getEncoded()) + "\n-----END PRIVATE KEY-----\n");

        EHealthHospitalRepository repo = new EHealthHospitalRepository();
        JwtService jwtService = new JwtService();
        AbacPolicyEngine policyEngine = new AbacPolicyEngine();
        AuditTrailService auditService = new AuditTrailService(tempDir.resolve("grpc-audit.jsonl"));

        JwtAuthServerInterceptor jwtInterceptor = new JwtAuthServerInterceptor(jwtService, auditService);
        AbacAuthorizationInterceptor abacInterceptor =
                new AbacAuthorizationInterceptor(policyEngine, repo, auditService, () -> 14);

        Server server = NettyServerBuilder.forPort(0)
                .sslContext(GrpcSslContexts.forServer(certFile, keyFile).build())
                .addService(ServerInterceptors.interceptForward(
                        new AuthServiceImpl(repo, jwtService, auditService), jwtInterceptor))
                .addService(ServerInterceptors.interceptForward(
                        new MedicalRecordServiceImpl(repo, auditService), jwtInterceptor, abacInterceptor))
                .build()
                .start();

        ManagedChannel channel = NettyChannelBuilder.forAddress("localhost", server.getPort())
                .sslContext(GrpcSslContexts.forClient().trustManager(certFile).build())
                .build();

        try {
            AuthServiceGrpc.AuthServiceBlockingStub authStub = AuthServiceGrpc.newBlockingStub(channel);
            MedicalRecordServiceGrpc.MedicalRecordServiceBlockingStub recordStub =
                    MedicalRecordServiceGrpc.newBlockingStub(channel);

            // 1. Sem JWT -> UNAUTHENTICATED
            StatusRuntimeException noAuthEx = assertThrows(StatusRuntimeException.class,
                    () -> recordStub.getRecord(GetRecordRequest.newBuilder().setPatientId("PAC-101").build()));
            assertEquals(Status.Code.UNAUTHENTICATED, noAuthEx.getStatus().getCode());

            // 2. Médico em plantão (14h) lê e atualiza PAC-101
            AuthResponse carlosAuth = authStub.authenticate(
                    AuthRequest.newBuilder().setProfessionalId("dr.carlos").setPassword("senha123").build());
            JwtClientCallCredentials carlosCreds = new JwtClientCallCredentials(carlosAuth.getJwtToken(), "node-cardio");

            MedicalRecordResponse pac101 = recordStub.withCallCredentials(carlosCreds)
                    .getRecord(GetRecordRequest.newBuilder().setPatientId("PAC-101").build());
            assertEquals("João Pedro Almeida", pac101.getPatientName());

            UpdateRecordResponse updated = recordStub.withCallCredentials(carlosCreds)
                    .updateRecord(UpdateRecordRequest.newBuilder()
                            .setPatientId("PAC-101")
                            .setPrescription("Losartana 50mg + Hidroclorotiazida 25mg")
                            .build());
            assertTrue(updated.getSuccess());

            // 3. Médico sem vínculo -> PERMISSION_DENIED
            StatusRuntimeException wrongPatientEx = assertThrows(StatusRuntimeException.class,
                    () -> recordStub.withCallCredentials(carlosCreds)
                            .getRecord(GetRecordRequest.newBuilder().setPatientId("PAC-202").build()));
            assertEquals(Status.Code.PERMISSION_DENIED, wrongPatientEx.getStatus().getCode());

            // 4. Médico fora do plantão (Dr. Silva 20h-06h às 14h) -> PERMISSION_DENIED
            AuthResponse silvaAuth = authStub.authenticate(
                    AuthRequest.newBuilder().setProfessionalId("dr.silva").setPassword("senha123").build());
            JwtClientCallCredentials silvaCreds = new JwtClientCallCredentials(silvaAuth.getJwtToken(), "node-uti");
            StatusRuntimeException offShiftEx = assertThrows(StatusRuntimeException.class,
                    () -> recordStub.withCallCredentials(silvaCreds)
                            .getRecord(GetRecordRequest.newBuilder().setPatientId("PAC-202").build()));
            assertEquals(Status.Code.PERMISSION_DENIED, offShiftEx.getStatus().getCode());

            // 5. Enfermeira atualiza sinais vitais (OK), mas prescrição é negada
            AuthResponse anaAuth = authStub.authenticate(
                    AuthRequest.newBuilder().setProfessionalId("enf.ana").setPassword("senha123").build());
            JwtClientCallCredentials anaCreds = new JwtClientCallCredentials(anaAuth.getJwtToken(), "node-enf");
            assertTrue(recordStub.withCallCredentials(anaCreds).updateRecord(
                    UpdateRecordRequest.newBuilder().setPatientId("PAC-101").setVitalSigns("PA 118/76").build())
                    .getSuccess());
            StatusRuntimeException nurseRxEx = assertThrows(StatusRuntimeException.class,
                    () -> recordStub.withCallCredentials(anaCreds).updateRecord(
                            UpdateRecordRequest.newBuilder().setPatientId("PAC-101").setPrescription("Bloqueado").build()));
            assertEquals(Status.Code.PERMISSION_DENIED, nurseRxEx.getStatus().getCode());

            // 6. Auditor consulta stream imutável e valida integridade SHA-256
            AuthResponse marinaAuth = authStub.authenticate(
                    AuthRequest.newBuilder().setProfessionalId("aud.marina").setPassword("senha123").build());
            JwtClientCallCredentials marinaCreds = new JwtClientCallCredentials(marinaAuth.getJwtToken(), "node-audit");

            Iterator<AuditLogEntry> stream = recordStub.withCallCredentials(marinaCreds)
                    .streamAuditLogs(AuditQueryRequest.newBuilder().setVerifyHashChain(true).build());
            List<AuditLogEntry> entries = new ArrayList<>();
            stream.forEachRemaining(entries::add);

            assertTrue(entries.size() >= 9, "Todos os eventos de sucesso e negação devem estar auditados.");
            assertTrue(entries.stream().allMatch(AuditLogEntry::getChainVerified));
            assertTrue(entries.stream().anyMatch(e -> "DENIED_AUTH".equals(e.getOutcome())));
            assertTrue(entries.stream().anyMatch(e -> "DENIED_ABAC".equals(e.getOutcome())));
        } finally {
            channel.shutdownNow().awaitTermination(5, TimeUnit.SECONDS);
            server.shutdownNow().awaitTermination(5, TimeUnit.SECONDS);
        }
    }
}
