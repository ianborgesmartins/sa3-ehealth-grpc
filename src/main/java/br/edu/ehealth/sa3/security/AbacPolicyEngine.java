package br.edu.ehealth.sa3.security;

import br.edu.ehealth.sa3.model.MedicalRecord;

/**
 * Motor de decisão ABAC (Attribute-Based Access Control) para o domínio hospitalar.
 * Avalia atributos do sujeito (papel, departamento, plantão, vínculos),
 * do recurso (prontuário, médico responsável, departamento),
 * da ação (READ, WRITE_CLINICAL, WRITE_VITALS, AUDIT_STREAM)
 * e do ambiente (hora corrente do plantão).
 */
public class AbacPolicyEngine {

    public enum Action {
        READ_RECORD,
        WRITE_CLINICAL_RECORD,
        WRITE_VITAL_SIGNS,
        STREAM_AUDIT_LOGS
    }

    public record Decision(boolean permitted, String reason) {
        public static Decision allow(String reason) { return new Decision(true, reason); }
        public static Decision deny(String reason) { return new Decision(false, reason); }
    }

    public Decision evaluate(PrincipalContext subject, MedicalRecord record, Action action, int currentHour) {
        if (subject == null) {
            return Decision.deny("Contexto de autenticação ausente.");
        }

        if (action == Action.STREAM_AUDIT_LOGS) {
            if ("AUDITOR".equals(subject.role())) {
                return Decision.allow("Auditor autorizado para leitura contínua da trilha de auditoria.");
            }
            return Decision.deny("Apenas o papel AUDITOR pode consultar a trilha de auditoria.");
        }

        if (record == null) {
            return Decision.deny("Prontuário solicitado não encontrado.");
        }

        // Regra temporal de plantão (suporta plantões diurnos e noturnos que cruzam meia-noite)
        if (!isWithinShift(currentHour, subject.shiftStartHour(), subject.shiftEndHour())) {
            return Decision.deny(String.format(
                    "Fora da janela de plantão (%02dh-%02dh); hora atual=%02dh.",
                    subject.shiftStartHour(), subject.shiftEndHour(), currentHour));
        }

        return switch (subject.role()) {
            case "MEDICO" -> evaluateDoctor(subject, record, action);
            case "ENFERMEIRO" -> evaluateNurse(subject, record, action);
            case "AUDITOR" -> evaluateAuditor(action);
            default -> Decision.deny("Papel desconhecido: " + subject.role());
        };
    }

    private Decision evaluateDoctor(PrincipalContext subject, MedicalRecord record, Action action) {
        boolean isAttending = subject.professionalId().equals(record.getAttendingDoctorId())
                || subject.assignedPatients().contains(record.getPatientId());

        if (!isAttending) {
            return Decision.deny("Médico não possui vínculo assistencial com o paciente " + record.getPatientId() + ".");
        }
        if (!subject.department().equals(record.getDepartment())) {
            return Decision.deny("Departamento do médico incompatível com o setor do prontuário.");
        }
        return Decision.allow("Médico responsável em plantão autorizado para " + action + ".");
    }

    private Decision evaluateNurse(PrincipalContext subject, MedicalRecord record, Action action) {
        boolean isAssigned = record.getAssignedNurseIds().contains(subject.professionalId())
                || subject.assignedPatients().contains(record.getPatientId());

        if (!isAssigned || !subject.department().equals(record.getDepartment())) {
            return Decision.deny("Enfermeiro não alocado ao paciente/setor " + record.getPatientId() + ".");
        }
        if (action == Action.WRITE_CLINICAL_RECORD) {
            return Decision.deny("Enfermeiro não possui permissão para alterar diagnóstico ou prescrição médica.");
        }
        return Decision.allow("Enfermeiro em plantão autorizado para " + action + ".");
    }

    private Decision evaluateAuditor(Action action) {
        if (action == Action.READ_RECORD) {
            return Decision.allow("Auditor autorizado para inspeção somente leitura do prontuário.");
        }
        return Decision.deny("Auditor não possui permissão de escrita em prontuários clínicos.");
    }

    public static boolean isWithinShift(int hour, int startHour, int endHour) {
        if (startHour == 0 && endHour == 24) {
            return true;
        }
        if (startHour < endHour) {
            return hour >= startHour && hour < endHour;
        }
        // Plantão noturno que cruza a meia-noite (ex: 20h às 06h)
        return hour >= startHour || hour < endHour;
    }
}
