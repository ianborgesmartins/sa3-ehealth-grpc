package br.edu.ehealth.sa3.model;

import java.util.Set;

/**
 * Representa o perfil de um profissional de saúde ou auditor cadastrado no hospital,
 * contendo atributos utilizados tanto na emissão do JWT quanto na avaliação ABAC.
 */
public record ProfessionalProfile(
        String professionalId,
        String password,
        String fullName,
        String role,
        String department,
        int shiftStartHour,
        int shiftEndHour,
        Set<String> assignedPatients
) {
}
