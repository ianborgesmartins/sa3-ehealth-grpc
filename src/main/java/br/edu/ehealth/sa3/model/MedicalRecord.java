package br.edu.ehealth.sa3.model;

import java.util.Set;

/**
 * Entidade de domínio que representa o Prontuário Eletrônico do Paciente (PEP),
 * armazenando dados clínicos e os atributos de vínculo assistencial para o ABAC.
 */
public class MedicalRecord {
    private final String patientId;
    private final String patientName;
    private final String department;
    private final String attendingDoctorId;
    private final Set<String> assignedNurseIds;
    private String diagnosis;
    private String prescription;
    private String vitalSigns;
    private String lastUpdatedBy;
    private String lastUpdatedAt;

    public MedicalRecord(
            String patientId,
            String patientName,
            String department,
            String attendingDoctorId,
            Set<String> assignedNurseIds,
            String diagnosis,
            String prescription,
            String vitalSigns,
            String lastUpdatedBy,
            String lastUpdatedAt) {
        this.patientId = patientId;
        this.patientName = patientName;
        this.department = department;
        this.attendingDoctorId = attendingDoctorId;
        this.assignedNurseIds = assignedNurseIds;
        this.diagnosis = diagnosis;
        this.prescription = prescription;
        this.vitalSigns = vitalSigns;
        this.lastUpdatedBy = lastUpdatedBy;
        this.lastUpdatedAt = lastUpdatedAt;
    }

    public String getPatientId() { return patientId; }
    public String getPatientName() { return patientName; }
    public String getDepartment() { return department; }
    public String getAttendingDoctorId() { return attendingDoctorId; }
    public Set<String> getAssignedNurseIds() { return assignedNurseIds; }
    public String getDiagnosis() { return diagnosis; }
    public String getPrescription() { return prescription; }
    public String getVitalSigns() { return vitalSigns; }
    public String getLastUpdatedBy() { return lastUpdatedBy; }
    public String getLastUpdatedAt() { return lastUpdatedAt; }

    public synchronized void updateClinicalData(
            String diagnosis, String prescription, String vitalSigns, String updatedBy, String updatedAt) {
        if (diagnosis != null && !diagnosis.isBlank()) {
            this.diagnosis = diagnosis;
        }
        if (prescription != null && !prescription.isBlank()) {
            this.prescription = prescription;
        }
        if (vitalSigns != null && !vitalSigns.isBlank()) {
            this.vitalSigns = vitalSigns;
        }
        this.lastUpdatedBy = updatedBy;
        this.lastUpdatedAt = updatedAt;
    }
}
