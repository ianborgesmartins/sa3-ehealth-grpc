package br.edu.ehealth.sa3.repository;

import br.edu.ehealth.sa3.model.MedicalRecord;
import br.edu.ehealth.sa3.model.ProfessionalProfile;

import java.time.Instant;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Repositório em memória thread-safe simulando a base hospitalar de profissionais e prontuários.
 */
public class EHealthHospitalRepository {
    private final Map<String, ProfessionalProfile> professionals = new ConcurrentHashMap<>();
    private final Map<String, MedicalRecord> records = new ConcurrentHashMap<>();

    public EHealthHospitalRepository() {
        seedInitialData();
    }

    private void seedInitialData() {
        // Médicos com diferentes janelas de plantão e pacientes atribuídos
        professionals.put("dr.carlos", new ProfessionalProfile(
                "dr.carlos", "senha123", "Dr. Carlos Eduardo",
                "MEDICO", "CARDIOLOGIA", 8, 20, Set.of("PAC-101")
        ));
        professionals.put("dr.silva", new ProfessionalProfile(
                "dr.silva", "senha123", "Dr. Roberto Silva",
                "MEDICO", "UTI", 20, 6, Set.of("PAC-202") // plantão noturno 20h às 06h
        ));
        // Enfermeira alocada na Cardiologia (plantão 07h às 19h)
        professionals.put("enf.ana", new ProfessionalProfile(
                "enf.ana", "senha123", "Enf. Ana Paula",
                "ENFERMEIRO", "CARDIOLOGIA", 7, 19, Set.of("PAC-101")
        ));
        // Auditora de conformidade LGPD / Auditoria Clínica (acesso 00h às 24h)
        professionals.put("aud.marina", new ProfessionalProfile(
                "aud.marina", "senha123", "Marina Costa (Auditora)",
                "AUDITOR", "AUDITORIA", 0, 24, Set.of()
        ));

        String now = Instant.now().toString();
        records.put("PAC-101", new MedicalRecord(
                "PAC-101",
                "João Pedro Almeida",
                "CARDIOLOGIA",
                "dr.carlos",
                Set.of("enf.ana"),
                "Hipertensão arterial controlada",
                "Losartana 50mg 1x/dia",
                "PA 120/80 mmHg, FC 72 bpm",
                "dr.carlos",
                now
        ));
        records.put("PAC-202", new MedicalRecord(
                "PAC-202",
                "Maria Clara Souza",
                "UTI",
                "dr.silva",
                Set.of(),
                "Insuficiência respiratória aguda em monitoramento",
                "Suporte de O2 contínuo e monitoramento multiparamétrico",
                "SpO2 94%, FC 88 bpm",
                "dr.silva",
                now
        ));
    }

    public Optional<ProfessionalProfile> findProfessional(String professionalId) {
        return Optional.ofNullable(professionals.get(professionalId));
    }

    public Optional<MedicalRecord> findRecord(String patientId) {
        return Optional.ofNullable(records.get(patientId));
    }
}
