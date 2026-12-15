package br.edu.ehealth.sa3;

import br.edu.ehealth.sa3.audit.AuditTrailService;
import br.edu.ehealth.sa3.model.MedicalRecord;
import br.edu.ehealth.sa3.model.ProfessionalProfile;
import br.edu.ehealth.sa3.repository.EHealthHospitalRepository;
import br.edu.ehealth.sa3.security.AbacPolicyEngine;
import br.edu.ehealth.sa3.security.AbacPolicyEngine.Action;
import br.edu.ehealth.sa3.security.AbacPolicyEngine.Decision;
import br.edu.ehealth.sa3.security.JwtService;
import br.edu.ehealth.sa3.security.PrincipalContext;
import io.jsonwebtoken.JwtException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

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
}
