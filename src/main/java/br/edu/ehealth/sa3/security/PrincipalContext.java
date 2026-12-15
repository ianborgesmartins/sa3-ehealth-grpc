package br.edu.ehealth.sa3.security;

import io.grpc.Context;

import java.util.Set;

/**
 * Contexto autenticado propagado via io.grpc.Context ao longo do ciclo da chamada RPC.
 */
public record PrincipalContext(
        String professionalId,
        String role,
        String department,
        int shiftStartHour,
        int shiftEndHour,
        Set<String> assignedPatients,
        String originIp,
        String originNode
) {
    public static final Context.Key<PrincipalContext> CONTEXT_KEY = Context.key("sa3-principal");
}
